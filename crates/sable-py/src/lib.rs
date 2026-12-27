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
#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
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
