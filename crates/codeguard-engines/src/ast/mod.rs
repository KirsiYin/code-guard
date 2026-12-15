pub mod complexity;
pub mod fallback;
pub mod hygiene;
pub mod outline;
pub mod references;
pub mod symbols;

pub use complexity::{analyze_file_complexity, check_dir_fanout, check_file_complexity_issues};
pub use fallback::detect_hardcoded_fallbacks;
pub use hygiene::check_file_hygiene;
pub use outline::{extract_outline, read_symbol_slice};
pub use references::find_ast_references_in_file;
pub use symbols::{analyze_file_ast, FileAstAnalysis, ImportBinding, LocalDecl};
