pub mod complexity;
pub mod fallback;
pub mod hygiene;
pub mod outline;
pub mod references;
pub mod symbols;

pub use complexity::{
    analyze_file_complexity, check_dir_fanout, check_file_complexity_issues,
    check_file_complexity_issues_with_parsed,
};
pub use fallback::{detect_hardcoded_fallbacks, detect_hardcoded_fallbacks_with_parsed};
pub use hygiene::{check_file_hygiene, check_file_hygiene_with_parsed};
pub use outline::{extract_outline, extract_outline_with_parsed, read_symbol_slice};
pub use references::{find_ast_references_in_file, find_ast_references_in_file_with_options};
pub use symbols::{
    FileAstAnalysis, ImportBinding, LocalDecl, analyze_file_ast, analyze_file_ast_with_parsed,
    ident_hash,
};
