pub mod complexity;
pub mod fallback;
pub mod outline;
pub mod references;
pub mod symbols;

pub use complexity::{analyze_file_complexity, check_file_complexity_issues};
pub use fallback::detect_hardcoded_fallbacks;
pub use outline::{extract_outline, read_symbol_slice};
pub use references::find_ast_references_in_file;
pub use symbols::{analyze_file_ast, FileAstAnalysis, ImportBinding, LocalDecl};
