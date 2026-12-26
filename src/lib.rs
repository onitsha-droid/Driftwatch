// Re-export all public modules so integration tests and downstream
// crates can use `driftwatch::scanner`, `driftwatch::fixer`, etc.
pub mod checks;
pub mod config;
pub mod db;
pub mod fixer;
pub mod mcp;
pub mod reporter;
pub mod scanner;
