//! Successful computations owned by one immutably borrowed canonical allocation.
//! Decode identity and prefix-sensitive authority are deliberately separate. Nothing here
//! survives the existing outer validation frame or changes a store/head validation boundary.
use super::managed::execution::{self, Receipt};
use super::*;
use crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame;
use ody_domain::canonical_delegation::DelegationError;
use std::{cell::RefCell, rc::Rc};

#[derive(Default)]
pub(crate) struct VerificationMemo {
    instructions: BTreeMap<usize, Rc<CompleteDelegatedInjection>>,
    plans: BTreeMap<usize, Option<Rc<Work>>>,
    prerequisite_orders: BTreeMap<(usize, usize), Rc<Vec<String>>>,
    receipts: BTreeMap<usize, Rc<Receipt>>,
    transitions: BTreeMap<usize, Rc<crate::services::stage_transition::Transition>>,
    matrices: BTreeMap<(usize, usize), Rc<Stage8CheckMatrix>>,
    statuses: BTreeMap<(usize, String), Option<Rc<Receipt>>>,
    unresolved: BTreeMap<(usize, String), Option<String>>,
    validated_receipts: BTreeSet<(usize, usize)>,
    validated_matrices: BTreeSet<(usize, usize, usize)>,
    report_summaries: BTreeMap<(usize, usize), ody_domain::canonical_delegation::Stage8ExecutionSummary>,
}

pub(crate) struct ValidationContext<'a> {
    records: &'a [StoredCanonicalSource],
    root: (usize, usize),
    memo: Rc<RefCell<VerificationMemo>>,
    _frame: DelegatedValidationMemoFrame<'a>,
}

impl<'a> ValidationContext<'a> {
    pub(crate) fn new(records: &'a [StoredCanonicalSource]) -> Self {
        let frame = DelegatedValidationMemoFrame::enter(records);
        let (root, memo) = frame.verification_storage();
        Self { records, root, memo, _frame: frame }
    }

    pub(crate) fn records(&self) -> &'a [StoredCanonicalSource] {
        self.records
    }

    fn key(&self, record: &StoredCanonicalSource) -> Option<usize> {
        let address = record as *const StoredCanonicalSource as usize;
        let offset = address.checked_sub(self.root.0)?;
        let width = std::mem::size_of::<StoredCanonicalSource>();
        (offset % width == 0 && offset / width < self.root.1).then_some(address)
    }

    pub(crate) fn instruction(
        &self,
        record: &StoredCanonicalSource,
    ) -> std::result::Result<Rc<CompleteDelegatedInjection>, DelegationError> {
        let key = self.key(record);
        if let Some(value) = key.and_then(|key| self.memo.borrow().instructions.get(&key).cloned())
        {
            return Ok(value);
        }
        let value = Rc::new(CompleteDelegatedInjection::decode(record.source().payload())?);
        if let Some(key) = key {
            self.memo.borrow_mut().instructions.insert(key, Rc::clone(&value));
        }
        Ok(value)
    }

    // A caller-owned value may share decoding only after exact equality with this allocation's
    // stored instruction. IDs, hashes, and an address outside the borrowed root are insufficient.
    fn known_instruction_key(&self, injection: &CompleteDelegatedInjection) -> Option<usize> {
        self
            .memo
            .borrow()
            .instructions
            .iter()
            .find(|(_, known)| {
                std::ptr::eq(known.as_ref(), injection)
                    || known.dispatch_id() == injection.dispatch_id() && known.as_ref() == injection
            })
            .map(|(key, _)| *key)
    }

    pub(super) fn cached_instruction_owner(
        &self,
        injection: &CompleteDelegatedInjection,
    ) -> Option<&'a StoredCanonicalSource> {
        let key = self.known_instruction_key(injection)?;
        self.records.iter().find(|row| self.key(row) == Some(key)
            && row.source().kind() == CanonicalSourceKind::InjectionBundle)
    }

    fn instruction_key(&self, injection: &CompleteDelegatedInjection) -> Option<usize> {
        if let Some(key) = self.known_instruction_key(injection) {
            return Some(key);
        }
        let bytes = injection.encode();
        let owner = self.records.iter().find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && r.source().payload() == bytes
        })?;
        let key = self.key(owner)?;
        self.memo.borrow_mut().instructions.insert(key, Rc::new(injection.clone()));
        Some(key)
    }

    pub(super) fn plan(&self, injection: &CompleteDelegatedInjection) -> Result<Option<Rc<Work>>> {
        let key = self.instruction_key(injection);
        if let Some(value) = key.and_then(|key| self.memo.borrow().plans.get(&key).cloned()) {
            return Ok(value);
        }
        let value = super::plan(injection)?.map(Rc::new);
        if let Some(key) = key {
            self.memo.borrow_mut().plans.insert(key, value.clone());
        }
        Ok(value)
    }

    /// The exact stored instruction and record prefix own the resolved inventory. Reuse only
    /// successful graph construction; current receipt states and execution authority stay separate.
    pub(super) fn prerequisite_order(
        &self,
        injection: &CompleteDelegatedInjection,
        compute: impl FnOnce() -> Result<Vec<String>>,
    ) -> Result<Rc<Vec<String>>> {
        let key = self.instruction_key(injection).map(|owner| (self.records.len(), owner));
        if let Some(value) = key.and_then(|key| self.memo.borrow().prerequisite_orders.get(&key).cloned()) {
            return Ok(value);
        }
        let value = Rc::new(compute()?);
        if let Some(key) = key {
            self.memo.borrow_mut().prerequisite_orders.insert(key, Rc::clone(&value));
        }
        Ok(value)
    }

    pub(super) fn receipt(&self, record: &StoredCanonicalSource) -> Result<Rc<Receipt>> {
        let key = self.key(record);
        if let Some(value) = key.and_then(|key| self.memo.borrow().receipts.get(&key).cloned()) {
            return Ok(value);
        }
        let value = Rc::new(execution::decode(record)?);
        if let Some(key) = key {
            self.memo.borrow_mut().receipts.insert(key, Rc::clone(&value));
        }
        Ok(value)
    }

    /// Decode only; authority remains prefix-sensitive. Never cached beyond this borrowed frame.
    pub(super) fn transition(&self, record: &StoredCanonicalSource) -> Result<Rc<crate::services::stage_transition::Transition>> {
        let key = self.key(record);
        if let Some(value) = key.and_then(|key| self.memo.borrow().transitions.get(&key).cloned()) {
            return Ok(value);
        }
        let value = Rc::new(crate::services::stage_transition::decode(record.source())?);
        if let Some(key) = key { self.memo.borrow_mut().transitions.insert(key, Rc::clone(&value)); }
        Ok(value)
    }

    pub(super) fn matrix(
        &self,
        injection: &CompleteDelegatedInjection,
        payload: &[u8],
    ) -> Result<Rc<Stage8CheckMatrix>> {
        let key = self.instruction_key(injection).zip(
            self.records
                .iter()
                .find(|r| followup::is_return(r) && r.source().payload() == payload)
                .and_then(|r| self.key(r)),
        );
        if let Some(value) = key.and_then(|key| self.memo.borrow().matrices.get(&key).cloned()) {
            return Ok(value);
        }
        let resolved = super::managed::stored_result::resolve(injection, payload, self.records)?;
        let value = Rc::new(
            injection.decode_stage8_check_matrix_return(&resolved).map_err(|e| e.to_string())?,
        );
        if let Some(key) = key {
            self.memo.borrow_mut().matrices.insert(key, Rc::clone(&value));
        }
        Ok(value)
    }

    // Lazy, cutoff-keyed query indexes preserve the existing traversal/error semantics. Eagerly
    // decoding an entire stream here would make unrelated malformed rows new failure causes.
    pub(super) fn status(&self, id: &str) -> Result<Option<Rc<Receipt>>> {
        let key = (self.records.len(), id.to_owned());
        if let Some(value) = self.memo.borrow().statuses.get(&key).cloned() {
            return Ok(value);
        }
        let mut value = None;
        for record in self.records.iter().rev().filter(|r| execution::is_record(r)) {
            let receipt = self.receipt(record)?;
            if receipt.run_id == id {
                value = Some(receipt);
                break;
            }
        }
        self.memo.borrow_mut().statuses.insert(key, value.clone());
        Ok(value)
    }

    pub(super) fn unresolved(&self, check: &str) -> Result<Option<String>> {
        let key = (self.records.len(), check.to_owned());
        if let Some(value) = self.memo.borrow().unresolved.get(&key).cloned() {
            return Ok(value);
        }
        let mut latest = BTreeMap::new();
        for record in self.records.iter().filter(|r| execution::is_record(r)) {
            let receipt = self.receipt(record)?;
            if receipt.check_id == check {
                latest.insert(receipt.run_id.clone(), receipt);
            }
        }
        let value = latest.into_values().find(|r| !r.event.terminal()).map(|r| r.run_id.clone());
        self.memo.borrow_mut().unresolved.insert(key, value.clone());
        Ok(value)
    }

    pub(super) fn validate_receipt(
        &self,
        record: &StoredCanonicalSource,
        validate: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // Only the exact next root row can reuse authority checked against this prefix.
        let key = self
            .key(record)
            .filter(|address| {
                self.root.0 + self.records.len() * std::mem::size_of::<StoredCanonicalSource>()
                    == *address
            })
            .map(|address| (self.records.len(), address));
        if key.is_some_and(|key| self.memo.borrow().validated_receipts.contains(&key)) {
            return Ok(());
        }
        validate()?;
        if let Some(key) = key {
            self.memo.borrow_mut().validated_receipts.insert(key);
        }
        Ok(())
    }

    fn matrix_key(
        &self,
        injection: &CompleteDelegatedInjection,
        matrix: &Stage8CheckMatrix,
    ) -> Option<(usize, usize, usize)> {
        let owner = self.instruction_key(injection);
        owner.and_then(|owner| {
            self.memo
                .borrow()
                .matrices
                .iter()
                .find(|((instruction, _), value)| {
                    *instruction == owner && std::ptr::eq(value.as_ref(), matrix)
                })
                .map(|((instruction, row), _)| (*instruction, *row, self.records.len()))
        })
    }

    pub(super) fn report_summary(
        &self,
        injection: &CompleteDelegatedInjection,
        matrix: &Stage8CheckMatrix,
    ) -> Result<ody_domain::canonical_delegation::Stage8ExecutionSummary> {
        let key = self.matrix_key(injection, matrix).map(|(owner, row, _)| (owner, row));
        if let Some(value) = key.and_then(|key| self.memo.borrow().report_summaries.get(&key).copied()) {
            return Ok(value);
        }
        // Always obtain the exact stored plan here, never accept a caller-modified Work as
        // the key. Execution receipts and prefix-sensitive authority remain separate checks.
        let work = self.plan(injection)?.ok_or("verification plan absent")?;
        let summary = super::validate_matrix(&work, matrix)?;
        if let Some(key) = key {
            self.memo.borrow_mut().report_summaries.insert(key, summary);
        }
        Ok(summary)
    }

    pub(super) fn validate_matrix(
        &self,
        injection: &CompleteDelegatedInjection,
        matrix: &Stage8CheckMatrix,
        validate: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let key = self.matrix_key(injection, matrix);
        if key.is_some_and(|key| self.memo.borrow().validated_matrices.contains(&key)) {
            return Ok(());
        }
        validate()?;
        if let Some(key) = key {
            self.memo.borrow_mut().validated_matrices.insert(key);
        }
        Ok(())
    }

    pub(super) fn instruction_matches(
        &self,
        owner: &StoredCanonicalSource,
        injection: &CompleteDelegatedInjection,
    ) -> bool {
        if let Some(key) = self.instruction_key(injection) {
            if let Some(known) = self.records.iter().find(|r| self.key(r) == Some(key)) {
                return known.source().payload() == owner.source().payload();
            }
        }
        owner.source().payload() == injection.encode()
    }
}
