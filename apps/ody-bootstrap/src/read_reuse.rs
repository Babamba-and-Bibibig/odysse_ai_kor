//! Optional successful-delivery reuse. Failure never blocks a required read.
use std::{error::Error,fs,io::Write,path::{Path,PathBuf}};
use ody_domain::canonical_evidence::Sha256Digest;
use serde_json::{json,Value};
type Result<T>=std::result::Result<T,Box<dyn Error+Send+Sync>>;
fn hash(bytes:&[u8])->String{Sha256Digest::of_payload(bytes).to_string()}
fn directory(root:&Path)->Result<PathBuf>{
    let mut path=root.to_path_buf();
    for component in [".xavi","read-deliveries"] {
        path.push(component);
        match fs::create_dir(&path){Ok(())=>{},Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())}
        if !fs::symlink_metadata(&path)?.file_type().is_dir(){return Err("read delivery parent is not plain".into())}
        #[cfg(unix)] if component=="read-deliveries" {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path,fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(path)
}
fn atomic(path:&Path,bytes:&[u8])->Result<()> {
    let temporary=path.with_extension(format!("{}-{}.tmp",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
    let mut options=fs::OpenOptions::new();options.write(true).create_new(true);
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;options.mode(0o600);}
    let mut file=options.open(&temporary)?;file.write_all(bytes)?;file.sync_all()?;drop(file);
    fs::rename(&temporary,path)?;Ok(())
}
/// New compact boundaries invalidate prior delivered output without inspecting each receipt.
pub(crate) fn compact(root:&Path,session:&str,boundary:&[u8])->Result<()> {
    atomic(&directory(root)?.join(format!("epoch-{}",hash(session.as_bytes()))),hash(boundary).as_bytes())
}
pub(crate) struct Delivery {path:PathBuf, identity:Value, version:String}
impl Delivery {
    fn field_scope(identity:&Value)->Option<Value> {
        matches!(identity["intent"]["kind"].as_str(),Some("cycle-status"|"context"|"summary"))
            .then(||json!({"session":identity["session"],"boundary":identity["boundary"],
                "epoch":identity["epoch"],"cycle":identity["intent"]["cycle"]}))
    }
    /// A name for two explanatory fields retained by the caller. It carries
    /// no source version, execution data, or claim of successful delivery.
    pub(crate) fn guidance_key(&self, operation: &Value) -> Option<String> {
        let scope = Self::field_scope(&self.identity)?;
        let shell = operation.get("project_shell_command_usage")?;
        let assistance = operation.get("assistance")?;
        Some(hash(&serde_json::to_vec(&(scope, shell, assistance)).ok()?))
    }
    fn field_path(&self)->Option<PathBuf> {
        Self::field_scope(&self.identity).map(|scope|self.path.with_file_name(
            format!("fields-{}.json",hash(scope.to_string().as_bytes()))))
    }
    /// Different queries share only equal, delivered JSON fields at the same
    /// source version. A new query still computes its own distinct fields.
    fn project_fields(&self,output:&[u8])->Result<Vec<u8>> {
        let Some(path)=self.field_path() else{return Ok(output.to_vec())};
        let saved=match fs::read(path){Ok(bytes)=>serde_json::from_slice::<Value>(&bytes)?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(output.to_vec()),Err(e)=>return Err(e.into())};
        if saved["version"]!=self.version{return Ok(output.to_vec())}
        let mut value:Value=serde_json::from_slice(output)?;
        let fields=value.as_object_mut().ok_or("query output is not an object")?;
        let mut reused=serde_json::Map::new();
        let mut verified = std::collections::HashMap::new();
        for (key,reference) in saved["fields"].as_object().ok_or("field index absent")? {
            let Some(current)=fields.get(key) else{continue};
            if key=="cycle_id" || key=="reused_fields" {continue}
            let path=PathBuf::from(reference["retained_result"].as_str().ok_or("field receipt absent")?);
            if path.parent()!=self.path.parent(){return Err("field receipt escaped cache".into())}
            let (prior, digest) = match verified.entry(path.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let receipt: Value = serde_json::from_slice(&fs::read(&path)?)?;
                    let text = receipt["output"].as_str().ok_or("field output absent")?;
                    let digest = hash(text.as_bytes());
                    if receipt["version"] != self.version || receipt["delivered"] != true
                        || receipt["sha256"] != digest
                        || Self::field_scope(&receipt["identity"]) != Self::field_scope(&self.identity) {
                        return Err("field delivery differs".into());
                    }
                    entry.insert((serde_json::from_str::<Value>(text)?, digest))
                }
            };
            if prior.get(key)!=Some(current){continue}
            let reference=json!({"retained_result":path,"field":key,"sha256":digest});
            // Do not replace tiny fields with a larger reference.
            if current.to_string().len()<=reference.to_string().len()+32 {continue}
            reused.insert(key.clone(),reference);
        }
        if reused.is_empty(){return Ok(output.to_vec())}
        for key in reused.keys(){fields.remove(key);}
        fields.insert("reused_fields".into(),Value::Object(reused));
        Ok(format!("{value}\n").into_bytes())
    }
    pub(crate) fn prepare(root:&Path,session:&str,boundary:&str,intent:Value,version:String)->Result<Self>{
        let dir=directory(root)?;
        let epoch=match fs::read(dir.join(format!("epoch-{}",hash(session.as_bytes())))){
            Ok(bytes)=>hash(&bytes),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>String::new(),Err(e)=>return Err(e.into())};
        let identity=json!({"session":session,"boundary":boundary,"intent":intent,"epoch":epoch});
        Ok(Self{path:dir.join(format!("{}.json",hash(identity.to_string().as_bytes()))),identity,version})
    }
    pub(crate) fn replay(&self,writer:&mut impl Write)->Result<bool>{
        let data=match fs::symlink_metadata(&self.path){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(e)=>return Err(e.into()),
            Ok(meta) if !meta.file_type().is_file()=>return Err("read receipt is not plain".into()),
            Ok(_)=>fs::read(&self.path)?};
        let saved:Value=serde_json::from_slice(&data)?;
        let text=saved["output"].as_str().ok_or("read receipt missing output")?;
        if saved["identity"]!=self.identity || saved["version"]!=self.version {return Ok(false)}
        if saved["sha256"]!=hash(text.as_bytes()) || saved["delivered"]!=true {return Err("read delivery integrity differs".into())}
        let reply=json!({"schema":"ody.read-reused.v1","unchanged":true,"sha256":saved["sha256"],
            "byte_length":text.len(),"retained_result":self.path,"next_action":saved["next_action"],
            "guidance":"This exact range was delivered in this context. Use that result. If its operation is waiting, consume the original session/event wait; unchanged state is not new progress."});
        writeln!(writer,"{reply}")?;writer.flush()?;Ok(true)
    }
    fn range_identity(identity:&Value)->Value {
        let mut identity=identity.clone();
        if let Some(intent)=identity["intent"].as_object_mut() {intent.remove("offset");intent.remove("max_bytes");intent.remove("expected_sha256");}
        identity
    }
    fn range_path(&self)->PathBuf {
        let identity=Self::range_identity(&self.identity);
        self.path.with_file_name(format!("ranges-{}.json",hash(identity.to_string().as_bytes())))
    }
    /// Reuse already delivered byte intervals, returning explicit gaps rather than
    /// repeating their text. This index is optional and never an execution grant.
    pub(crate) fn range_replay(&self,offset:usize,max_bytes:usize)->Result<Option<Value>> {
        let path=self.range_path();
        let saved=match fs::read(&path) {Ok(bytes)=>serde_json::from_slice::<Value>(&bytes)?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into())};
        if saved["version"]!=self.version{return Ok(None)}
        let total=saved["byte_length"].as_u64().ok_or("range length absent")? as usize;
        if offset>=total || max_bytes==0{return Ok(None)}
        let end=offset.saturating_add(max_bytes).min(total);
        let mut intervals=Vec::new();let mut references=Vec::new();
        for entry in saved["ranges"].as_array().ok_or("range list absent")? {
            let start=entry["offset"].as_u64().ok_or("range start absent")? as usize;
            let finish=entry["end"].as_u64().ok_or("range end absent")? as usize;
            if finish<=start {return Err("invalid saved interval".into())}
            if start>=end || finish<=offset {continue}
            // The index alone is not proof: validate the retained delivered text.
            let file=PathBuf::from(entry["retained_result"].as_str().ok_or("range receipt absent")?);
            if file.parent()!=self.path.parent(){return Err("range receipt escaped its cache".into())}
            let receipt:Value=serde_json::from_slice(&fs::read(&file)?)?;
            let output=receipt["output"].as_str().ok_or("range output absent")?;
            if Self::range_identity(&receipt["identity"])!=Self::range_identity(&self.identity)
                || receipt["version"]!=self.version || receipt["sha256"]!=hash(output.as_bytes())
                || receipt["delivered"]!=true{return Err("range delivery changed".into())}
            let page:Value=serde_json::from_str(output)?;
            let text=page["text"].as_str().ok_or("range text absent")?;
            if page["sha256"]!=saved["sha256"] || page["byte_length"]!=saved["byte_length"]
                || page["offset"]!=start || page["next_offset"]!=finish || text.len()!=finish-start{return Err("range content differs".into())}
            if offset>=start && offset<finish && !text.is_char_boundary(offset-start){return Err("invalid UTF-8 page start".into())}
            intervals.push((start.max(offset),finish.min(end)));
            references.push(json!({"offset":start.max(offset),"end":finish.min(end),"retained_result":file,"sha256":receipt["sha256"]}));
        }
        if intervals.is_empty(){return Ok(None)}
        intervals.sort();let mut cursor=offset;let mut unread=Vec::new();
        for (start,finish) in intervals {if start>cursor{unread.push(json!({"offset":cursor,"max_bytes":start-cursor}));}cursor=cursor.max(finish);}
        if cursor<end{unread.push(json!({"offset":cursor,"max_bytes":end-cursor}));}
        Ok(Some(json!({"schema":"ody.read-range-reused.v1","requested_offset":offset,"requested_end":end,
            "reused_ranges":references,"unread_ranges":unread,"sha256":saved["sha256"],"byte_length":total,
            "guidance":"Use delivered text for reused ranges. Read only the explicit unread ranges; no execution or result reconstruction is requested."})))
    }
    pub(crate) fn delivered(&self,output:&[u8])->Result<()> {
        // Unbounded stdout may have been truncated by the host. Do not treat it
        // as a complete model delivery; paged reads remain eligible independently.
        if output.len()>6144 {return Ok(())}
        let text=std::str::from_utf8(output)?;
        let value:Value=serde_json::from_slice(output).unwrap_or(Value::Null);
        let record=json!({"schema":"ody.read-delivery.v1","identity":self.identity,"version":self.version,
            "delivered":true,"sha256":hash(output),"output":text,"next_action":value.get("next_operation")});
        atomic(&self.path,&serde_json::to_vec(&record)?)?;
        if let Some(path)=self.field_path() {
            let mut fields=fs::read(&path).ok().and_then(|bytes|serde_json::from_slice::<Value>(&bytes).ok())
                .filter(|saved|saved["version"]==self.version)
                .and_then(|saved|saved["fields"].as_object().cloned()).unwrap_or_default();
            if let Some(object)=value.as_object() {for key in object.keys().filter(|key|key.as_str()!="reused_fields") {
                fields.insert(key.clone(),json!({"retained_result":self.path}));
            }}
            atomic(&path,&serde_json::to_vec(&json!({"version":self.version,"fields":fields}))?)?;
        }
        if value["schema"]=="ody.stage8-result-page.v1" {
            let path=self.range_path();
            let mut ranges=fs::read(&path).ok().and_then(|bytes|serde_json::from_slice::<Value>(&bytes).ok())
                .filter(|saved|saved["version"]==self.version)
                .and_then(|saved|saved["ranges"].as_array().cloned()).unwrap_or_default();
            ranges.retain(|range|range["retained_result"]!=json!(self.path));
            ranges.push(json!({"offset":value["offset"],"end":value["next_offset"],"retained_result":self.path}));
            if ranges.len()>1024 {ranges.drain(..ranges.len()-1024);}
            atomic(&path,&serde_json::to_vec(&json!({"version":self.version,"sha256":value["sha256"],
                "byte_length":value["byte_length"],"ranges":ranges}))?)?;
        }
        Ok(())
    }
}

pub(crate) fn deliver(cache:Option<&Delivery>,output:&[u8],writer:&mut impl Write)->Result<()> {
    let projected=cache.map(|cache|cache.project_fields(output)).transpose()
        .unwrap_or_else(|error|{eprintln!("Ody 필드 재사용 생략: {error}");None});
    let bytes=projected.as_deref().unwrap_or(output);
    writer.write_all(bytes)?;writer.flush()?;
    if let Some(cache)=cache {if let Err(error)=cache.delivered(bytes){eprintln!("Ody 조회 영수증 생략: {error}");}}
    Ok(())
}
/// Only bounded admission/control files are external inputs to cycle status.
/// No full canonical DB scan or product-tree hashing is performed.
pub(crate) fn external_version(root:&Path,cycle:&str)->Result<String>{
    let cycle_root=root.join(".xavi/cycles").join(cycle);
    let mut entries=Vec::new();
    for base in [cycle_root.join("bash-admissions"),root.join(".xavi/operational-exits"),root.join(".xavi/cycle-stop-requests")] {
        collect(&base,0,&mut entries)?;
    }
    Ok(hash(&serde_json::to_vec(&entries)?))
}
fn collect(path:&Path,depth:usize,entries:&mut Vec<(String,String)>)->Result<()> {
    if depth>3 || entries.len()>4096{return Err("external read version exceeds bounded scope".into())}
    let meta=match fs::symlink_metadata(path){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into())};
    if meta.file_type().is_symlink(){return Err("external read version is not plain".into())}
    if meta.is_dir(){let mut paths=fs::read_dir(path)?.map(|e|e.map(|e|e.path())).collect::<std::io::Result<Vec<_>>>()?;paths.sort();for child in paths{collect(&child,depth+1,entries)?;}}
    else {if meta.len()>65536{return Err("external read version is unbounded".into())} entries.push((path.display().to_string(),hash(&fs::read(path)?)));}
    Ok(())
}

pub(crate) fn rewrite(root:&Path,input:&ody_project_system::codex_hook::CodexHookInput,
    response:ody_project_system::codex_hook::CodexHookResponse,executable:&Path)
    ->ody_project_system::codex_hook::CodexHookResponse {
    use ody_project_system::codex_hook::CodexHookResponse;
    if !input.is_pre_tool_use() || !matches!(response.control_response(),CodexHookResponse::Continue){return response}
    if !input.tool_activity().is_some_and(|t|t.tool_name=="Bash") {return response}
    let Some(bash)=input.bash_pre_tool() else{return response};
    let Ok(mut argv)=crate::codex_hook_entrypoint::parse_single_shell_command(bash.command()) else{return response};
    if argv.first().map(String::as_str)!=executable.to_str(){return response}
    if !matches!((argv.get(1).map(String::as_str),argv.get(2).map(String::as_str)),
        (Some("cycle"),Some("status" | "context" | "summary"))|(Some("verification"),Some("read-result"))){return response}
    if argv.iter().any(|a| a=="--delegated-review") {return response}
    if argv.iter().any(|a|a=="--read-session"||a=="--read-boundary"){return response}
    let Some(turn)=input.runtime_turn_id() else{return response};
    let _=root;
    argv.extend(["--read-session".into(),input.runtime_session_id().into(),"--read-boundary".into(),
        format!("{}:{turn}",input.observed_runtime_agent_id().unwrap_or("root"))]);
    let quote=|s:&str|format!("'{}'",s.replace('\'',"'\\''"));
    let command=argv.iter().map(|s|quote(s)).collect::<Vec<_>>().join(" ");
    let mut updated=bash.tool_input().clone();updated["command"]=json!(command);
    let updated=CodexHookResponse::AllowPreToolWithUpdatedInput{updated_input:updated};
    match response {CodexHookResponse::WithNotice{notice:Some(notice),kind,..}=>updated.with_notice_kind(kind,notice),_=>updated}
}
