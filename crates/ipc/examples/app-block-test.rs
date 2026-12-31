//! Actual typed UI client diagnostic. Use only a disposable lab executable.
use fluorite_ipc::model::{self, AppBlockOperation, ManagedBlock};
fn main() -> std::io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("Expected lab fixture path"))?;
    if !std::env::var("COMPUTERNAME").is_ok_and(|s| s.eq_ignore_ascii_case("Windows11-Lab"))
        || !path.eq_ignore_ascii_case(r"C:\ProgramData\fluorite-lab-fixtures\fw-B\traffic.exe")
    {
        return Err(std::io::Error::other("This diagnostic is lab-only"));
    }
    let initial = model::app_block(&path, AppBlockOperation::Status)?;
    if initial != ManagedBlock::None {
        return Err(std::io::Error::other("Unexpected existing managed block"));
    }
    let result = (|| {
        if model::app_block(&path, AppBlockOperation::Block)? != ManagedBlock::Blocked
            || model::app_block(&path, AppBlockOperation::Status)? != ManagedBlock::Blocked
        {
            return Err(std::io::Error::other("Block verification failed"));
        }
        Ok::<_, std::io::Error>(())
    })();
    let removed = model::app_block(&path, AppBlockOperation::Remove)?;
    assert_eq!(removed, ManagedBlock::None);
    result?;
    println!("Typed app block, status and removal passed");
    Ok(())
}
