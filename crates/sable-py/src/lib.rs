use pyo3::{exceptions::PyRuntimeError, prelude::*};
use sable_core::{execute, Action, Quorum};
use std::path::PathBuf;
fn invoke(py: Python, root: PathBuf, action: Action) -> PyResult<(Vec<String>, i32)> {
    py.detach(move || execute(&root, action))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}
#[pyfunction]
#[pyo3(signature=(root,threshold=None,shares=None))]
fn init_vault(
    py: Python,
    root: PathBuf,
    threshold: Option<usize>,
    shares: Option<usize>,
) -> PyResult<()> {
    let q = match (threshold, shares) {
        (None, None) => None,
        (Some(k), Some(n)) => Some(policy(k, n)?),
        _ => {
            return Err(PyRuntimeError::new_err(
                "provide both --threshold and --shares",
            ))
        }
    };
    invoke(py, root, Action::Init(q)).map(drop)
}
fn policy(k: usize, n: usize) -> PyResult<Quorum> {
    Quorum::new(k, n).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}
#[pyfunction]
#[pyo3(signature=(root,threshold,shares,rotate_root=false))]
fn rekey(
    py: Python,
    root: PathBuf,
    threshold: usize,
    shares: usize,
    rotate_root: bool,
) -> PyResult<()> {
    let q = policy(threshold, shares)?;
    let action = if rotate_root {
        Action::RotateRoot(q)
    } else {
        Action::Rekey(q)
    };
    invoke(py, root, action).map(drop)
}
#[pyfunction]
fn migrate(py: Python, root: PathBuf) -> PyResult<()> {
    invoke(py, root, Action::Migrate).map(drop)
}
#[pyfunction]
fn set_secret(py: Python, root: PathBuf, key: String) -> PyResult<()> {
    invoke(py, root, Action::Set(key)).map(drop)
}
#[pyfunction]
fn delete_secret(py: Python, root: PathBuf, key: String) -> PyResult<()> {
    invoke(py, root, Action::Delete(key)).map(drop)
}
#[pyfunction]
fn list_keys(py: Python, root: PathBuf) -> PyResult<Vec<String>> {
    Ok(invoke(py, root, Action::List)?.0)
}
#[pyfunction]
fn run_command(py: Python, root: PathBuf, args: Vec<String>) -> PyResult<i32> {
    Ok(invoke(py, root, Action::Run(args))?.1)
}
#[pyfunction]
fn verify_audit(py: Python, root: PathBuf) -> PyResult<()> {
    invoke(py, root, Action::Verify).map(drop)
}
#[pyfunction]
fn refresh_inventory(py: Python, root: PathBuf) -> PyResult<String> {
    let (keys, _) = invoke(py, root, Action::Inventory)?;
    keys.into_iter()
        .next()
        .ok_or_else(|| PyRuntimeError::new_err("missing inventory key"))
}

#[pyfunction]
#[pyo3(signature=(root,required,pin,inventory_only,*,allow_unpinned=false,expected_sha256=None))]
fn check_policy(
    py: Python,
    root: PathBuf,
    required: Vec<String>,
    pin: Option<String>,
    inventory_only: bool,
    allow_unpinned: bool,
    expected_sha256: Option<String>,
) -> PyResult<Vec<String>> {
    py.detach(move || {
        sable_core::check(
            &root,
            &required,
            pin.as_deref(),
            inventory_only,
            allow_unpinned,
            expected_sha256.as_deref(),
        )
    })
    .map_err(|err| PyRuntimeError::new_err(err.to_string()))
}
#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentKey>()?;
    m.add_function(wrap_pyfunction!(identity, m)?)?;
    m.add_function(wrap_pyfunction!(daemon, m)?)?;
    m.add_function(wrap_pyfunction!(leased_run, m)?)?;
    m.add_function(wrap_pyfunction!(check_policy, m)?)?;
    m.add_function(wrap_pyfunction!(refresh_inventory, m)?)?;
    m.add_function(wrap_pyfunction!(migrate, m)?)?;
    m.add_function(wrap_pyfunction!(rekey, m)?)?;
    m.add_function(wrap_pyfunction!(init_vault, m)?)?;
    m.add_function(wrap_pyfunction!(set_secret, m)?)?;
    m.add_function(wrap_pyfunction!(delete_secret, m)?)?;
    m.add_function(wrap_pyfunction!(list_keys, m)?)?;
    m.add_function(wrap_pyfunction!(run_command, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit, m)?)?;
    Ok(())
}
#[pyfunction]
fn daemon(
    py: Python,
    root: PathBuf,
    op: String,
    arg: String,
    ttl: u64,
) -> PyResult<(String, Option<String>)> {
    py.detach(move || sable_core::rpc::call(&root, &op, &arg, ttl))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}
#[pyfunction]
fn leased_run(
    py: Python,
    root: PathBuf,
    args: Vec<String>,
    role: String,
    ttl: u64,
) -> PyResult<i32> {
    py.detach(move || sable_core::rpc::try_run(&root, &args, Some(&role), ttl))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?
        .ok_or_else(|| PyRuntimeError::new_err("daemon required"))
}

#[pyfunction]
fn identity(
    py: Python,
    root: PathBuf,
    op: String,
    arg: String,
    ttl: u64,
) -> PyResult<(String, Vec<u8>)> {
    py.detach(move || sable_core::rpc::identity(&root, &op, &arg, ttl))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}
#[pyclass]
struct AgentKey(Option<sable_core::AgentKey>);
#[pymethods]
impl AgentKey {
    #[new]
    fn new() -> PyResult<Self> {
        sable_core::AgentKey::generate()
            .map(|v| Self(Some(v)))
            .map_err(|_| PyRuntimeError::new_err("key generation failed"))
    }
    fn public(&self) -> PyResult<String> {
        Ok(self
            .0
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("key consumed"))?
            .public()
            .into())
    }
    fn install(&mut self, cert: &str, user: &str, ttl: u64, composite: bool) -> PyResult<()> {
        self.0
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("key consumed"))?
            .install(cert, user, ttl, composite)
            .map_err(|_| PyRuntimeError::new_err("agent installation failed"))
    }
}
