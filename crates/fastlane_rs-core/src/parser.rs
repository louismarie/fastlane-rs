use crate::ast::{
    Appfile, CallExpr, Deliverfile, Expr, Fastfile, Gymfile, HookBlock, LaneDef, Matchfile,
    PlatformBlock, PluginSpec, Pluginfile, Scanfile, Snapfile, Span, Stmt, StringPart, Supplyfile,
    Value,
};
use crate::error::FastlaneError;
use crate::lexer::{tokenize, RawStringSegment, Token, TokenKind};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MAX_DEPTH: usize = 64;
const MAX_IMPORT_DEPTH: usize = 32;

pub fn parse_fastfile(input: &str) -> Result<Fastfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_fastfile()
}

/// Normalize a relative import path within a confined root directory (rejecting `..` escape,
/// absolute paths, drive prefixes, and NUL bytes).
pub fn resolve_confined_import_path(
    current_file: &str,
    import_target: &str,
) -> Result<String, FastlaneError> {
    if import_target.is_empty() {
        return Err(FastlaneError::ImportPathError {
            message: "import path must not be empty".to_string(),
        });
    }
    if import_target.contains('\0') {
        return Err(FastlaneError::ImportPathError {
            message: "import path contains NUL byte".to_string(),
        });
    }
    if import_target.starts_with('/') || import_target.starts_with('\\') {
        return Err(FastlaneError::ImportPathError {
            message: format!("absolute import path rejected: '{import_target}'"),
        });
    }
    if import_target.len() >= 2 && import_target.as_bytes().get(1) == Some(&b':') {
        return Err(FastlaneError::ImportPathError {
            message: format!("drive-prefixed import path rejected: '{import_target}'"),
        });
    }

    let mut stack: Vec<String> = Vec::new();
    // Push parent directory segments of current_file
    if let Some((parent, _)) = current_file.rsplit_once('/') {
        for seg in parent.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg.to_string());
            }
        }
    }

    for seg in import_target.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(FastlaneError::ImportPathError {
                        message: format!(
                            "import path '{import_target}' escapes confined Fastfile root"
                        ),
                    });
                }
            }
            normal => stack.push(normal.to_string()),
        }
    }

    if stack.is_empty() {
        return Err(FastlaneError::ImportPathError {
            message: format!("import path '{import_target}' resolves to root directory"),
        });
    }
    Ok(stack.join("/"))
}

/// Parse a Fastfile and recursively resolve all `import("./...")` statements from an in-memory
/// virtual file map, enforcing strict path confinement and circular-import detection.
pub fn parse_fastfile_with_imports(
    entry_path: &str,
    files: &BTreeMap<String, String>,
) -> Result<Fastfile, FastlaneError> {
    let entry_norm = resolve_confined_import_path("", entry_path)?;
    let mut stack = Vec::new();
    resolve_imports_recursive(&entry_norm, &mut stack, &|rel| {
        files
            .get(rel)
            .cloned()
            .ok_or_else(|| FastlaneError::ImportPathError {
                message: format!("imported Fastfile not found: '{rel}'"),
            })
    })
}

/// Load a Fastfile from disk (`root_dir/entry_rel_path`) and recursively resolve all `import("./...")`
/// statements with strict symlink-aware path confinement and circular-import detection.
pub fn load_fastfile_with_imports(
    root_dir: &Path,
    entry_rel_path: &str,
) -> Result<Fastfile, FastlaneError> {
    let canonical_root = fs::canonicalize(root_dir)?;
    let entry_norm = resolve_confined_import_path("", entry_rel_path)?;
    let mut stack = Vec::new();
    resolve_imports_recursive(&entry_norm, &mut stack, &|rel| {
        let candidate = canonical_root.join(rel);
        let canonical_target =
            fs::canonicalize(&candidate).map_err(|_| FastlaneError::ImportPathError {
                message: format!("imported Fastfile not found: '{rel}'"),
            })?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(FastlaneError::ImportPathError {
                message: format!("imported Fastfile '{rel}' escapes confined root via symlink"),
            });
        }
        Ok(fs::read_to_string(&canonical_target)?)
    })
}

fn resolve_imports_recursive<F>(
    current_rel: &str,
    stack: &mut Vec<String>,
    loader: &F,
) -> Result<Fastfile, FastlaneError>
where
    F: Fn(&str) -> Result<String, FastlaneError>,
{
    if stack.iter().any(|p| p == current_rel) {
        let mut cycle = stack.clone();
        cycle.push(current_rel.to_string());
        return Err(FastlaneError::CyclicImport { stack: cycle });
    }
    if stack.len() >= MAX_IMPORT_DEPTH {
        return Err(FastlaneError::ImportPathError {
            message: format!("maximum Fastfile import depth ({MAX_IMPORT_DEPTH}) exceeded"),
        });
    }

    stack.push(current_rel.to_string());
    let src = loader(current_rel)?;
    let own = parse_fastfile(&src)?;

    let mut merged = Fastfile::default();
    for raw_imp in &own.imports {
        let resolved = resolve_confined_import_path(current_rel, raw_imp)?;
        let imported_ff = resolve_imports_recursive(&resolved, stack, loader)?;
        merge_fastfiles(&mut merged, imported_ff);
    }
    merge_fastfiles(&mut merged, own);
    stack.pop();
    Ok(merged)
}

fn merge_fastfiles(base: &mut Fastfile, overlay: Fastfile) {
    if overlay.default_platform.is_some() {
        base.default_platform = overlay.default_platform;
    }
    if overlay.fastlane_version.is_some() {
        base.fastlane_version = overlay.fastlane_version;
    }
    base.imports.extend(overlay.imports);
    base.top_level_calls.extend(overlay.top_level_calls);
    if overlay.before_all.is_some() {
        base.before_all = overlay.before_all;
    }
    if overlay.after_all.is_some() {
        base.after_all = overlay.after_all;
    }
    if overlay.before_each.is_some() {
        base.before_each = overlay.before_each;
    }
    if overlay.after_each.is_some() {
        base.after_each = overlay.after_each;
    }
    if overlay.error.is_some() {
        base.error = overlay.error;
    }
    for name in overlay.lane_order {
        if let Some(lane) = overlay.lanes.get(&name) {
            if !base.lanes.contains_key(&name) {
                base.lane_order.push(name.clone());
            }
            base.lanes.insert(name, lane.clone());
        }
    }
    for pname in overlay.platform_order {
        if let Some(pblock) = overlay.platforms.get(&pname) {
            if let Some(existing) = base.platforms.get_mut(&pname) {
                if pblock.before_all.is_some() {
                    existing.before_all = pblock.before_all.clone();
                }
                if pblock.after_all.is_some() {
                    existing.after_all = pblock.after_all.clone();
                }
                if pblock.before_each.is_some() {
                    existing.before_each = pblock.before_each.clone();
                }
                if pblock.after_each.is_some() {
                    existing.after_each = pblock.after_each.clone();
                }
                if pblock.error.is_some() {
                    existing.error = pblock.error.clone();
                }
                for lname in &pblock.lane_order {
                    if let Some(lane) = pblock.lanes.get(lname) {
                        if !existing.lanes.contains_key(lname) {
                            existing.lane_order.push(lname.clone());
                        }
                        existing.lanes.insert(lname.clone(), lane.clone());
                    }
                }
            } else {
                base.platform_order.push(pname.clone());
                base.platforms.insert(pname, pblock.clone());
            }
        }
    }
}

pub fn parse_appfile(input: &str) -> Result<Appfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_appfile()
}

pub fn parse_matchfile(input: &str) -> Result<Matchfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_matchfile()
}

pub fn parse_deliverfile(input: &str) -> Result<Deliverfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_deliverfile()
}

pub fn parse_gymfile(input: &str) -> Result<Gymfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_gymfile()
}

pub fn parse_scanfile(input: &str) -> Result<Scanfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_scanfile()
}

pub fn parse_supplyfile(input: &str) -> Result<Supplyfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_supplyfile()
}

pub fn parse_snapfile(input: &str) -> Result<Snapfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_snapfile()
}

pub fn parse_pluginfile(input: &str) -> Result<Pluginfile, FastlaneError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_pluginfile()
}

/// Complete collection of Fastlane per-tool configuration files loaded from a directory
/// (typically `fastlane/`).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct FastlaneConfigBundle {
    pub appfile: Option<Appfile>,
    pub matchfile: Option<Matchfile>,
    pub gymfile: Option<Gymfile>,
    pub scanfile: Option<Scanfile>,
    pub deliverfile: Option<Deliverfile>,
    pub supplyfile: Option<Supplyfile>,
    pub snapfile: Option<Snapfile>,
    pub pluginfile: Option<Pluginfile>,
}

/// Load and parse all present Fastlane `*file` configuration files from `dir`
/// (`Appfile`, `Matchfile`, `Gymfile`, `Scanfile`, `Deliverfile`, `Supplyfile`, `Snapfile`, `Pluginfile`).
pub fn load_fastlane_config_bundle(dir: &Path) -> Result<FastlaneConfigBundle, FastlaneError> {
    let mut bundle = FastlaneConfigBundle::default();
    let app_p = dir.join("Appfile");
    if app_p.is_file() {
        bundle.appfile = Some(parse_appfile(&fs::read_to_string(app_p)?)?);
    }
    let match_p = dir.join("Matchfile");
    if match_p.is_file() {
        bundle.matchfile = Some(parse_matchfile(&fs::read_to_string(match_p)?)?);
    }
    let gym_p = dir.join("Gymfile");
    if gym_p.is_file() {
        bundle.gymfile = Some(parse_gymfile(&fs::read_to_string(gym_p)?)?);
    }
    let scan_p = dir.join("Scanfile");
    if scan_p.is_file() {
        bundle.scanfile = Some(parse_scanfile(&fs::read_to_string(scan_p)?)?);
    }
    let deliver_p = dir.join("Deliverfile");
    if deliver_p.is_file() {
        bundle.deliverfile = Some(parse_deliverfile(&fs::read_to_string(deliver_p)?)?);
    }
    let supply_p = dir.join("Supplyfile");
    if supply_p.is_file() {
        bundle.supplyfile = Some(parse_supplyfile(&fs::read_to_string(supply_p)?)?);
    }
    let snap_p = dir.join("Snapfile");
    if snap_p.is_file() {
        bundle.snapfile = Some(parse_snapfile(&fs::read_to_string(snap_p)?)?);
    }
    let plugin_p = dir.join("Pluginfile");
    if plugin_p.is_file() {
        bundle.pluginfile = Some(parse_pluginfile(&fs::read_to_string(plugin_p)?)?);
    }
    Ok(bundle)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> &TokenKind {
        self.tokens
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn peek_n(&self, offset: usize) -> &TokenKind {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn current_span(&self) -> Span {
        self.tokens
            .get(self.pos)
            .map(|t| t.span)
            .unwrap_or(Span { line: 1, column: 1 })
    }

    fn advance(&mut self) -> Token {
        if let Some(tok) = self.tokens.get(self.pos).cloned() {
            self.pos += 1;
            tok
        } else {
            Token {
                kind: TokenKind::Eof,
                span: Span { line: 1, column: 1 },
            }
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), TokenKind::Newline) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: &TokenKind, label: &str) -> Result<Token, FastlaneError> {
        let span = self.current_span();
        if self.peek() == expected {
            Ok(self.advance())
        } else {
            Err(FastlaneError::ParseError {
                line: span.line,
                column: span.column,
                message: format!("expected {label}, found {:?}", self.peek()),
            })
        }
    }

    fn enter_depth(&mut self) -> Result<(), FastlaneError> {
        if self.depth >= MAX_DEPTH {
            let span = self.current_span();
            return Err(FastlaneError::ParseError {
                line: span.line,
                column: span.column,
                message: "maximum nesting depth exceeded".to_string(),
            });
        }
        self.depth += 1;
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_fastfile(&mut self) -> Result<Fastfile, FastlaneError> {
        let mut ff = Fastfile::default();
        let mut pending_desc: Vec<String> = Vec::new();

        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            match self.peek().clone() {
                TokenKind::Ident(ref name) if name == "default_platform" => {
                    pending_desc.clear();
                    self.advance();
                    let plat = self.parse_single_symbol_or_string_arg()?;
                    ff.default_platform = Some(plat);
                }
                TokenKind::Ident(ref name)
                    if name == "fastlane_version" || name == "min_fastlane_version" =>
                {
                    pending_desc.clear();
                    self.advance();
                    let ver = self.parse_single_symbol_or_string_arg()?;
                    ff.fastlane_version = Some(ver);
                }
                TokenKind::Ident(ref name) if name == "desc" => {
                    self.advance();
                    let d = self.parse_single_symbol_or_string_arg()?;
                    pending_desc.push(d);
                }
                TokenKind::Ident(ref name) if name == "platform" => {
                    pending_desc.clear();
                    let block = self.parse_platform_block()?;
                    if !ff.platforms.contains_key(&block.name) {
                        ff.platform_order.push(block.name.clone());
                    }
                    ff.platforms.insert(block.name.clone(), block);
                }
                TokenKind::Ident(ref name) if name == "import" => {
                    pending_desc.clear();
                    self.advance();
                    let target = self.parse_single_symbol_or_string_arg()?;
                    ff.imports.push(target);
                }
                TokenKind::Ident(ref name) if name == "before_all" => {
                    pending_desc.clear();
                    self.advance();
                    ff.before_all = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref name) if name == "after_all" => {
                    pending_desc.clear();
                    self.advance();
                    ff.after_all = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref name) if name == "before_each" => {
                    pending_desc.clear();
                    self.advance();
                    ff.before_each = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref name) if name == "after_each" => {
                    pending_desc.clear();
                    self.advance();
                    ff.after_each = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref name) if name == "error" => {
                    pending_desc.clear();
                    self.advance();
                    ff.error = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref name) if name == "lane" || name == "private_lane" => {
                    let is_private = name == "private_lane";
                    let desc = if pending_desc.is_empty() {
                        None
                    } else {
                        Some(std::mem::take(&mut pending_desc).join("\n"))
                    };
                    let lane = self.parse_lane_def(is_private, desc)?;
                    if !ff.lanes.contains_key(&lane.name) {
                        ff.lane_order.push(lane.name.clone());
                    }
                    ff.lanes.insert(lane.name.clone(), lane);
                }
                _ => {
                    pending_desc.clear();
                    let stmt = self.parse_stmt()?;
                    if let Stmt::Call(call) = stmt {
                        ff.top_level_calls.push(call);
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }

        Ok(ff)
    }

    fn parse_platform_block(&mut self) -> Result<PlatformBlock, FastlaneError> {
        self.enter_depth()?;
        self.advance(); // consume `platform`
        let name = self.parse_single_symbol_or_string_arg()?;
        self.expect(&TokenKind::Do, "'do'")?;
        self.skip_newlines();

        let mut block = PlatformBlock {
            name,
            before_all: None,
            after_all: None,
            before_each: None,
            after_each: None,
            error: None,
            lanes: BTreeMap::new(),
            lane_order: Vec::new(),
        };
        let mut pending_desc: Vec<String> = Vec::new();

        while !matches!(self.peek(), TokenKind::End | TokenKind::Eof) {
            let before_pos = self.pos;
            match self.peek().clone() {
                TokenKind::Ident(ref kw) if kw == "desc" => {
                    self.advance();
                    let d = self.parse_single_symbol_or_string_arg()?;
                    pending_desc.push(d);
                }
                TokenKind::Ident(ref kw) if kw == "before_all" => {
                    pending_desc.clear();
                    self.advance();
                    block.before_all = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref kw) if kw == "after_all" => {
                    pending_desc.clear();
                    self.advance();
                    block.after_all = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref kw) if kw == "before_each" => {
                    pending_desc.clear();
                    self.advance();
                    block.before_each = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref kw) if kw == "after_each" => {
                    pending_desc.clear();
                    self.advance();
                    block.after_each = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref kw) if kw == "error" => {
                    pending_desc.clear();
                    self.advance();
                    block.error = Some(self.parse_hook_block()?);
                }
                TokenKind::Ident(ref kw) if kw == "lane" || kw == "private_lane" => {
                    let is_private = kw == "private_lane";
                    let desc = if pending_desc.is_empty() {
                        None
                    } else {
                        Some(std::mem::take(&mut pending_desc).join("\n"))
                    };
                    let lane = self.parse_lane_def(is_private, desc)?;
                    if !block.lanes.contains_key(&lane.name) {
                        block.lane_order.push(lane.name.clone());
                    }
                    block.lanes.insert(lane.name.clone(), lane);
                }
                _ => {
                    pending_desc.clear();
                    let _ = self.parse_stmt()?;
                }
            }
            if self.pos == before_pos {
                self.leave_depth();
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token inside platform block: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }

        let res = self.expect(&TokenKind::End, "'end' closing platform block");
        self.leave_depth();
        res?;
        Ok(block)
    }

    fn parse_hook_block(&mut self) -> Result<HookBlock, FastlaneError> {
        self.enter_depth()?;
        self.expect(&TokenKind::Do, "'do'")?;
        let params = self.parse_optional_block_params()?;
        let body = self.parse_block_body(&[TokenKind::End])?;
        let res = self.expect(&TokenKind::End, "'end' closing hook block");
        self.leave_depth();
        res?;
        Ok(HookBlock { params, body })
    }

    fn parse_lane_def(
        &mut self,
        is_private: bool,
        description: Option<String>,
    ) -> Result<LaneDef, FastlaneError> {
        self.enter_depth()?;
        self.advance(); // consume `lane` or `private_lane`
        let name = self.parse_single_symbol_or_string_arg()?;
        self.expect(&TokenKind::Do, "'do'")?;
        let params = self.parse_optional_block_params()?;
        let body = self.parse_block_body(&[TokenKind::End])?;
        let res = self.expect(&TokenKind::End, "'end' closing lane block");
        self.leave_depth();
        res?;
        Ok(LaneDef {
            name,
            description,
            is_private,
            params,
            body,
        })
    }

    fn parse_optional_block_params(&mut self) -> Result<Vec<String>, FastlaneError> {
        let mut params = Vec::new();
        if matches!(self.peek(), TokenKind::Pipe) {
            self.advance(); // consume `|`
            while !matches!(self.peek(), TokenKind::Pipe | TokenKind::Eof) {
                match self.advance().kind {
                    TokenKind::Ident(p) => params.push(p),
                    other => {
                        let span = self.current_span();
                        return Err(FastlaneError::ParseError {
                            line: span.line,
                            column: span.column,
                            message: format!("expected parameter name, found {other:?}"),
                        });
                    }
                }
                if matches!(self.peek(), TokenKind::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::Pipe, "closing '|'")?;
        }
        Ok(params)
    }

    fn parse_block_body(&mut self, terminators: &[TokenKind]) -> Result<Vec<Stmt>, FastlaneError> {
        let mut stmts = Vec::new();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) && !terminators.contains(self.peek()) {
            let before_pos = self.pos;
            stmts.push(self.parse_stmt()?);
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in block body: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, FastlaneError> {
        let span = self.current_span();
        let stmt = match self.peek().clone() {
            TokenKind::If | TokenKind::Unless => return self.parse_if_stmt(),
            TokenKind::Ident(ref name) if name == "raise" => {
                self.advance();
                let msg = if matches!(self.peek(), TokenKind::LParen) {
                    self.advance();
                    let e = self.parse_expr()?;
                    self.expect(&TokenKind::RParen, "')'")?;
                    e
                } else if !matches!(
                    self.peek(),
                    TokenKind::Newline | TokenKind::End | TokenKind::Eof
                ) {
                    self.parse_expr()?
                } else {
                    Expr::String("RuntimeError".to_string())
                };
                Stmt::Raise {
                    message: msg,
                    line: span.line,
                }
            }
            TokenKind::Ident(ref name) if name == "return" => {
                self.advance();
                let value = if matches!(
                    self.peek(),
                    TokenKind::Newline
                        | TokenKind::End
                        | TokenKind::Eof
                        | TokenKind::If
                        | TokenKind::Unless
                ) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                Stmt::Return {
                    value,
                    line: span.line,
                }
            }
            TokenKind::Ident(ref name)
                if name == "ENV" && matches!(self.peek_n(1), TokenKind::LBracket) =>
            {
                // Could be `ENV["KEY"] = value`
                let saved = self.pos;
                self.advance(); // ENV
                self.advance(); // [
                let key_expr = self.parse_expr()?;
                self.expect(&TokenKind::RBracket, "']'")?;
                if matches!(self.peek(), TokenKind::Assign) {
                    self.advance();
                    let val = self.parse_expr()?;
                    let key = match key_expr {
                        Expr::String(s) | Expr::Symbol(s) => s,
                        _ => {
                            return Err(FastlaneError::ParseError {
                                line: span.line,
                                column: span.column,
                                message: "ENV assignment key must be a string literal".to_string(),
                            });
                        }
                    };
                    Stmt::EnvAssign {
                        key,
                        value: val,
                        line: span.line,
                    }
                } else {
                    self.pos = saved;
                    let expr = self.parse_expr()?;
                    Stmt::Call(CallExpr {
                        receiver: None,
                        name: "__expr__".to_string(),
                        positional: vec![expr],
                        kwargs: BTreeMap::new(),
                        line: span.line,
                    })
                }
            }
            TokenKind::Ident(ref name)
                if name == "lane_context" && matches!(self.peek_n(1), TokenKind::LBracket) =>
            {
                let saved = self.pos;
                self.advance(); // lane_context
                self.advance(); // [
                let key_expr = self.parse_expr()?;
                self.expect(&TokenKind::RBracket, "']'")?;
                if matches!(self.peek(), TokenKind::Assign) {
                    self.advance();
                    let val = self.parse_expr()?;
                    Stmt::LaneContextAssign {
                        key: key_expr,
                        value: val,
                        line: span.line,
                    }
                } else {
                    self.pos = saved;
                    let expr = self.parse_expr()?;
                    Stmt::Call(CallExpr {
                        receiver: None,
                        name: "__expr__".to_string(),
                        positional: vec![expr],
                        kwargs: BTreeMap::new(),
                        line: span.line,
                    })
                }
            }
            TokenKind::Ident(name) => {
                // Variable assignment: `var = expr`
                if matches!(self.peek_n(1), TokenKind::Assign) {
                    self.advance(); // ident
                    self.advance(); // =
                    let value = self.parse_expr()?;
                    Stmt::Assign {
                        name,
                        value,
                        line: span.line,
                    }
                } else {
                    let call = self.parse_call_stmt()?;
                    Stmt::Call(call)
                }
            }
            TokenKind::StringLit(_)
            | TokenKind::InterpString(_)
            | TokenKind::Int(_)
            | TokenKind::Bool(_)
            | TokenKind::Nil
            | TokenKind::Symbol(_)
            | TokenKind::LBracket
            | TokenKind::LBrace => {
                let expr = self.parse_expr()?;
                Stmt::Expr {
                    expr,
                    line: span.line,
                }
            }
            other => {
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token at start of statement: {other:?}"),
                });
            }
        };

        // Support Ruby trailing modifier: `setup_ci if is_ci` / `slack(...) unless skip`
        if matches!(self.peek(), TokenKind::If | TokenKind::Unless) {
            let negated = matches!(self.advance().kind, TokenKind::Unless);
            let condition = self.parse_expr()?;
            return Ok(Stmt::If {
                condition,
                then_body: vec![stmt],
                else_body: Vec::new(),
                negated,
                line: span.line,
            });
        }

        Ok(stmt)
    }

    fn parse_if_stmt(&mut self) -> Result<Stmt, FastlaneError> {
        self.enter_depth()?;
        let span = self.current_span();
        let negated = matches!(self.advance().kind, TokenKind::Unless);
        let condition = self.parse_expr()?;
        self.skip_newlines();
        let then_body =
            self.parse_block_body(&[TokenKind::Else, TokenKind::Elsif, TokenKind::End])?;
        let else_body = if matches!(self.peek(), TokenKind::Elsif) {
            // Desugar `elsif` into nested `if` inside `else_body`
            let nested = self.parse_elsif_chain()?;
            vec![nested]
        } else if matches!(self.peek(), TokenKind::Else) {
            self.advance();
            let eb = self.parse_block_body(&[TokenKind::End])?;
            self.expect(&TokenKind::End, "'end' closing if/else block")?;
            eb
        } else {
            self.expect(&TokenKind::End, "'end' closing if block")?;
            Vec::new()
        };
        self.leave_depth();
        Ok(Stmt::If {
            condition,
            then_body,
            else_body,
            negated,
            line: span.line,
        })
    }

    fn parse_elsif_chain(&mut self) -> Result<Stmt, FastlaneError> {
        self.enter_depth()?;
        let span = self.current_span();
        self.advance(); // consume `elsif`
        let condition = self.parse_expr()?;
        self.skip_newlines();
        let then_body =
            self.parse_block_body(&[TokenKind::Else, TokenKind::Elsif, TokenKind::End])?;
        let else_body = if matches!(self.peek(), TokenKind::Elsif) {
            vec![self.parse_elsif_chain()?]
        } else if matches!(self.peek(), TokenKind::Else) {
            self.advance();
            let eb = self.parse_block_body(&[TokenKind::End])?;
            self.expect(&TokenKind::End, "'end' closing elsif/else block")?;
            eb
        } else {
            self.expect(&TokenKind::End, "'end' closing elsif block")?;
            Vec::new()
        };
        self.leave_depth();
        Ok(Stmt::If {
            condition,
            then_body,
            else_body,
            negated: false,
            line: span.line,
        })
    }

    fn parse_call_stmt(&mut self) -> Result<CallExpr, FastlaneError> {
        let span = self.current_span();
        let first = match self.advance().kind {
            TokenKind::Ident(s) => s,
            other => {
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("expected action or method name, found {other:?}"),
                });
            }
        };

        let (receiver, name) = if matches!(self.peek(), TokenKind::Dot) {
            self.advance();
            let method = match self.advance().kind {
                TokenKind::Ident(m) => m,
                other => {
                    let s2 = self.current_span();
                    return Err(FastlaneError::ParseError {
                        line: s2.line,
                        column: s2.column,
                        message: format!("expected method name after '.', found {other:?}"),
                    });
                }
            };
            (Some(first), method)
        } else {
            (None, first)
        };

        let mut positional = Vec::new();
        let mut kwargs = BTreeMap::new();

        if matches!(self.peek(), TokenKind::LParen) {
            self.parse_paren_args(&mut positional, &mut kwargs)?;
        } else if self.starts_unparenthesized_arg() {
            self.parse_bare_args(&mut positional, &mut kwargs)?;
        }

        Ok(CallExpr {
            receiver,
            name,
            positional,
            kwargs,
            line: span.line,
        })
    }

    fn starts_unparenthesized_arg(&self) -> bool {
        matches!(
            self.peek(),
            TokenKind::StringLit(_)
                | TokenKind::InterpString(_)
                | TokenKind::Symbol(_)
                | TokenKind::KeywordLabel(_)
                | TokenKind::Int(_)
                | TokenKind::Bool(_)
                | TokenKind::Nil
                | TokenKind::LBracket
                | TokenKind::LBrace
                | TokenKind::Ident(_)
        )
    }

    fn parse_paren_args(
        &mut self,
        positional: &mut Vec<Expr>,
        kwargs: &mut BTreeMap<String, Expr>,
    ) -> Result<(), FastlaneError> {
        self.enter_depth()?;
        self.expect(&TokenKind::LParen, "'('")?;
        self.skip_newlines();

        while !matches!(self.peek(), TokenKind::RParen | TokenKind::Eof) {
            let before_pos = self.pos;
            self.parse_single_arg(positional, kwargs)?;
            self.skip_newlines();
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
                self.skip_newlines();
            } else {
                break;
            }
            if self.pos == before_pos {
                break;
            }
        }

        let res = self.expect(&TokenKind::RParen, "')'");
        self.leave_depth();
        res?;
        Ok(())
    }

    fn parse_bare_args(
        &mut self,
        positional: &mut Vec<Expr>,
        kwargs: &mut BTreeMap<String, Expr>,
    ) -> Result<(), FastlaneError> {
        self.enter_depth()?;
        loop {
            let before_pos = self.pos;
            self.parse_single_arg(positional, kwargs)?;
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
                self.skip_newlines();
                if matches!(
                    self.peek(),
                    TokenKind::Newline | TokenKind::End | TokenKind::Eof
                ) {
                    break;
                }
            } else {
                break;
            }
            if self.pos == before_pos {
                break;
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_single_arg(
        &mut self,
        positional: &mut Vec<Expr>,
        kwargs: &mut BTreeMap<String, Expr>,
    ) -> Result<(), FastlaneError> {
        if let TokenKind::KeywordLabel(key) = self.peek().clone() {
            self.advance();
            self.skip_newlines();
            let val = self.parse_expr()?;
            kwargs.insert(key, val);
            return Ok(());
        }
        // Hashrocket kwarg in call: `:key => val` or `"key" => val`
        if matches!(self.peek(), TokenKind::Symbol(_) | TokenKind::StringLit(_))
            && matches!(self.peek_n(1), TokenKind::FatArrow)
        {
            let key = match self.advance().kind {
                TokenKind::Symbol(s) | TokenKind::StringLit(s) => s,
                _ => String::new(),
            };
            self.advance(); // =>
            self.skip_newlines();
            let val = self.parse_expr()?;
            kwargs.insert(key, val);
            return Ok(());
        }
        let expr = self.parse_expr()?;
        positional.push(expr);
        Ok(())
    }

    fn parse_expr(&mut self) -> Result<Expr, FastlaneError> {
        self.parse_or_expr()
    }

    fn parse_or_expr(&mut self) -> Result<Expr, FastlaneError> {
        let mut left = self.parse_eq_expr()?;
        while matches!(self.peek(), TokenKind::OrOr) {
            self.advance();
            let right = self.parse_eq_expr()?;
            left = Expr::BinaryOr {
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_eq_expr(&mut self) -> Result<Expr, FastlaneError> {
        let mut left = self.parse_postfix_expr()?;
        while matches!(self.peek(), TokenKind::EqEq | TokenKind::NotEq) {
            let negated = matches!(self.advance().kind, TokenKind::NotEq);
            let right = self.parse_postfix_expr()?;
            left = Expr::BinaryEq {
                left: Box::new(left),
                right: Box::new(right),
                negated,
            };
        }
        Ok(left)
    }

    fn parse_postfix_expr(&mut self) -> Result<Expr, FastlaneError> {
        let mut expr = self.parse_primary_expr()?;
        while matches!(self.peek(), TokenKind::LBracket) {
            self.enter_depth()?;
            self.advance(); // [
            let index = self.parse_expr()?;
            let res = self.expect(&TokenKind::RBracket, "']'");
            self.leave_depth();
            res?;

            if let (Expr::Ident(ref name), Expr::String(ref key)) = (&expr, &index) {
                if name == "ENV" {
                    expr = Expr::EnvVar(key.clone());
                    continue;
                }
            }
            expr = Expr::Index {
                target: Box::new(expr),
                index: Box::new(index),
            };
        }
        Ok(expr)
    }

    fn parse_primary_expr(&mut self) -> Result<Expr, FastlaneError> {
        let span = self.current_span();
        match self.peek().clone() {
            TokenKind::StringLit(s) => {
                self.advance();
                Ok(Expr::String(s))
            }
            TokenKind::InterpString(segments) => {
                self.advance();
                let mut parts = Vec::new();
                for seg in segments {
                    match seg {
                        RawStringSegment::Literal(lit) => parts.push(StringPart::Literal(lit)),
                        RawStringSegment::Code(code) => {
                            let sub_tokens = tokenize(&code)?;
                            let mut sub_parser = Parser::new(sub_tokens);
                            sub_parser.depth = self.depth.saturating_add(1);
                            if sub_parser.depth >= MAX_DEPTH {
                                return Err(FastlaneError::ParseError {
                                    line: span.line,
                                    column: span.column,
                                    message: "maximum interpolation nesting depth exceeded"
                                        .to_string(),
                                });
                            }
                            let sub_expr = sub_parser.parse_expr()?;
                            parts.push(StringPart::Expr(sub_expr));
                        }
                    }
                }
                Ok(Expr::InterpolatedString(parts))
            }
            TokenKind::Symbol(s) => {
                self.advance();
                Ok(Expr::Symbol(s))
            }
            TokenKind::Int(n) => {
                self.advance();
                Ok(Expr::Int(n))
            }
            TokenKind::Bool(b) => {
                self.advance();
                Ok(Expr::Bool(b))
            }
            TokenKind::Nil => {
                self.advance();
                Ok(Expr::Nil)
            }
            TokenKind::LParen => {
                self.enter_depth()?;
                self.advance();
                self.skip_newlines();
                let inner = self.parse_expr()?;
                self.skip_newlines();
                let res = self.expect(&TokenKind::RParen, "')'");
                self.leave_depth();
                res?;
                Ok(inner)
            }
            TokenKind::LBracket => self.parse_array_expr(),
            TokenKind::LBrace => self.parse_hash_expr(),
            TokenKind::Ident(name) => {
                self.advance();
                // Check for Module::CONST (e.g. `SharedValues::BUILD_NUMBER`)
                if matches!(self.peek(), TokenKind::ColonColon) {
                    self.advance();
                    let const_name = match self.advance().kind {
                        TokenKind::Ident(c) => c,
                        other => {
                            let s2 = self.current_span();
                            return Err(FastlaneError::ParseError {
                                line: s2.line,
                                column: s2.column,
                                message: format!(
                                    "expected constant name after '::', found {other:?}"
                                ),
                            });
                        }
                    };
                    Ok(Expr::ConstPath {
                        module: name,
                        name: const_name,
                    })
                } else if matches!(self.peek(), TokenKind::Dot) {
                    self.advance();
                    let method = match self.advance().kind {
                        TokenKind::Ident(m) => m,
                        other => {
                            let s2 = self.current_span();
                            return Err(FastlaneError::ParseError {
                                line: s2.line,
                                column: s2.column,
                                message: format!("expected method name after '.', found {other:?}"),
                            });
                        }
                    };
                    let mut positional = Vec::new();
                    let mut kwargs = BTreeMap::new();
                    if matches!(self.peek(), TokenKind::LParen) {
                        self.parse_paren_args(&mut positional, &mut kwargs)?;
                    }
                    Ok(Expr::Call(CallExpr {
                        receiver: Some(name),
                        name: method,
                        positional,
                        kwargs,
                        line: span.line,
                    }))
                } else if matches!(self.peek(), TokenKind::LParen) {
                    let mut positional = Vec::new();
                    let mut kwargs = BTreeMap::new();
                    self.parse_paren_args(&mut positional, &mut kwargs)?;
                    Ok(Expr::Call(CallExpr {
                        receiver: None,
                        name,
                        positional,
                        kwargs,
                        line: span.line,
                    }))
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            other => Err(FastlaneError::ParseError {
                line: span.line,
                column: span.column,
                message: format!("expected expression, found {other:?}"),
            }),
        }
    }

    fn parse_array_expr(&mut self) -> Result<Expr, FastlaneError> {
        self.enter_depth()?;
        self.expect(&TokenKind::LBracket, "'['")?;
        self.skip_newlines();
        let mut items = Vec::new();
        while !matches!(self.peek(), TokenKind::RBracket | TokenKind::Eof) {
            let before_pos = self.pos;
            items.push(self.parse_expr()?);
            self.skip_newlines();
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
                self.skip_newlines();
            } else {
                break;
            }
            if self.pos == before_pos {
                break;
            }
        }
        let res = self.expect(&TokenKind::RBracket, "']'");
        self.leave_depth();
        res?;
        Ok(Expr::Array(items))
    }

    fn parse_hash_expr(&mut self) -> Result<Expr, FastlaneError> {
        self.enter_depth()?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        self.skip_newlines();
        let mut pairs = Vec::new();
        while !matches!(self.peek(), TokenKind::RBrace | TokenKind::Eof) {
            let before_pos = self.pos;
            let (key, val) = if let TokenKind::KeywordLabel(k) = self.peek().clone() {
                self.advance();
                self.skip_newlines();
                let v = self.parse_expr()?;
                (Expr::String(k), v)
            } else {
                let k = self.parse_expr()?;
                self.skip_newlines();
                self.expect(&TokenKind::FatArrow, "'=>'")?;
                self.skip_newlines();
                let v = self.parse_expr()?;
                (k, v)
            };
            pairs.push((key, val));
            self.skip_newlines();
            if matches!(self.peek(), TokenKind::Comma) {
                self.advance();
                self.skip_newlines();
            } else {
                break;
            }
            if self.pos == before_pos {
                break;
            }
        }
        let res = self.expect(&TokenKind::RBrace, "'}'");
        self.leave_depth();
        res?;
        Ok(Expr::Hash(pairs))
    }

    fn parse_single_symbol_or_string_arg(&mut self) -> Result<String, FastlaneError> {
        let has_paren = if matches!(self.peek(), TokenKind::LParen) {
            self.advance();
            self.skip_newlines();
            true
        } else {
            false
        };
        let span = self.current_span();
        let val = match self.advance().kind {
            TokenKind::Symbol(s) | TokenKind::StringLit(s) | TokenKind::Ident(s) => s,
            other => {
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("expected symbol or string, found {other:?}"),
                });
            }
        };
        if has_paren {
            self.skip_newlines();
            self.expect(&TokenKind::RParen, "')'")?;
        }
        Ok(val)
    }

    fn parse_appfile(&mut self) -> Result<Appfile, FastlaneError> {
        let mut app = Appfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            match self.peek().clone() {
                TokenKind::Ident(ref kw) if kw == "for_platform" || kw == "for_lane" => {
                    let is_platform = kw == "for_platform";
                    self.advance();
                    let target = self.parse_single_symbol_or_string_arg()?;
                    self.expect(&TokenKind::Do, "'do'")?;
                    let body = self.parse_block_body(&[TokenKind::End])?;
                    self.expect(&TokenKind::End, "'end'")?;
                    let mut overrides = BTreeMap::new();
                    for stmt in body {
                        if let Stmt::Call(call) = stmt {
                            if let Some(first) = call.positional.first() {
                                overrides.insert(call.name, static_eval_expr(first));
                            }
                        }
                    }
                    if is_platform {
                        app.for_platform.insert(target, overrides);
                    } else {
                        app.for_lane.insert(target, overrides);
                    }
                }
                _ => {
                    let stmt = self.parse_stmt()?;
                    if let Stmt::Call(call) = stmt {
                        let first_val = call.positional.first().map(static_eval_expr);
                        if let Some(val) = first_val {
                            match call.name.as_str() {
                                "app_identifier" => {
                                    app.app_identifier = Some(val.to_display_string());
                                }
                                "apple_id" => app.apple_id = Some(val.to_display_string()),
                                "itc_team_id" => app.itc_team_id = Some(val.to_display_string()),
                                "team_id" => app.team_id = Some(val.to_display_string()),
                                "json_key_file" => {
                                    app.json_key_file = Some(val.to_display_string());
                                }
                                "package_name" => app.package_name = Some(val.to_display_string()),
                                other => {
                                    app.extra.insert(other.to_string(), val);
                                }
                            }
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Appfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(app)
    }

    fn parse_matchfile(&mut self) -> Result<Matchfile, FastlaneError> {
        let mut mf = Matchfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                let first_val = call.positional.first().map(static_eval_expr);
                if let Some(val) = first_val {
                    match call.name.as_str() {
                        "git_url" => mf.git_url = Some(val.to_display_string()),
                        "storage_mode" => mf.storage_mode = Some(val.to_display_string()),
                        "type" => mf.match_type = Some(val.to_display_string()),
                        "app_identifier" => match val {
                            Value::Array(items) => {
                                mf.app_identifier =
                                    items.iter().map(Value::to_display_string).collect();
                            }
                            other => {
                                mf.app_identifier = vec![other.to_display_string()];
                            }
                        },
                        "username" => mf.username = Some(val.to_display_string()),
                        "team_id" => mf.team_id = Some(val.to_display_string()),
                        "readonly" => mf.readonly = val.as_bool(),
                        "git_branch" => mf.git_branch = Some(val.to_display_string()),
                        other => {
                            mf.extra.insert(other.to_string(), val);
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Matchfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(mf)
    }

    fn parse_deliverfile(&mut self) -> Result<Deliverfile, FastlaneError> {
        let mut df = Deliverfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                let first_val = call.positional.first().map(static_eval_expr);
                if let Some(val) = first_val {
                    match call.name.as_str() {
                        "username" => df.username = Some(val.to_display_string()),
                        "app_identifier" => df.app_identifier = Some(val.to_display_string()),
                        "app_version" => df.app_version = Some(val.to_display_string()),
                        "ipa" => df.ipa = Some(val.to_display_string()),
                        "pkg" => df.pkg = Some(val.to_display_string()),
                        "metadata_path" => df.metadata_path = Some(val.to_display_string()),
                        "screenshots_path" => df.screenshots_path = Some(val.to_display_string()),
                        "submit_for_review" => df.submit_for_review = val.as_bool(),
                        "automatic_release" => df.automatic_release = val.as_bool(),
                        "force" => df.force = val.as_bool(),
                        "skip_screenshots" => df.skip_screenshots = val.as_bool(),
                        "skip_metadata" => df.skip_metadata = val.as_bool(),
                        other => {
                            df.extra.insert(other.to_string(), val);
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Deliverfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(df)
    }

    fn parse_gymfile(&mut self) -> Result<Gymfile, FastlaneError> {
        let mut gf = Gymfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                let first_val = call.positional.first().map(static_eval_expr);
                if let Some(val) = first_val {
                    match call.name.as_str() {
                        "scheme" => gf.scheme = Some(val.to_display_string()),
                        "workspace" => gf.workspace = Some(val.to_display_string()),
                        "project" => gf.project = Some(val.to_display_string()),
                        "configuration" => gf.configuration = Some(val.to_display_string()),
                        "export_method" => gf.export_method = Some(val.to_display_string()),
                        "output_directory" => gf.output_directory = Some(val.to_display_string()),
                        "output_name" => gf.output_name = Some(val.to_display_string()),
                        "clean" => gf.clean = val.as_bool(),
                        "silent" => gf.silent = val.as_bool(),
                        "include_bitcode" => gf.include_bitcode = val.as_bool(),
                        "include_symbols" => gf.include_symbols = val.as_bool(),
                        "xcargs" => gf.xcargs = Some(val.to_display_string()),
                        "export_options" => gf.export_options = Some(val),
                        other => {
                            gf.extra.insert(other.to_string(), val);
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Gymfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(gf)
    }

    fn parse_scanfile(&mut self) -> Result<Scanfile, FastlaneError> {
        let mut sf = Scanfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                let first_val = call.positional.first().map(static_eval_expr);
                if let Some(val) = first_val {
                    match call.name.as_str() {
                        "workspace" => sf.workspace = Some(val.to_display_string()),
                        "project" => sf.project = Some(val.to_display_string()),
                        "scheme" => sf.scheme = Some(val.to_display_string()),
                        "device" => sf.device = Some(val.to_display_string()),
                        "devices" => sf.devices = value_to_string_list(val),
                        "configuration" => sf.configuration = Some(val.to_display_string()),
                        "clean" => sf.clean = val.as_bool(),
                        "code_coverage" => sf.code_coverage = val.as_bool(),
                        "output_directory" => sf.output_directory = Some(val.to_display_string()),
                        "output_types" => sf.output_types = Some(val.to_display_string()),
                        "output_files" => sf.output_files = Some(val.to_display_string()),
                        "fail_build" => sf.fail_build = val.as_bool(),
                        "xcargs" => sf.xcargs = Some(val.to_display_string()),
                        "only_testing" => sf.only_testing = value_to_string_list(val),
                        "skip_testing" => sf.skip_testing = value_to_string_list(val),
                        other => {
                            sf.extra.insert(other.to_string(), val);
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Scanfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(sf)
    }

    fn parse_supplyfile(&mut self) -> Result<Supplyfile, FastlaneError> {
        let mut sf = Supplyfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                let first_val = call.positional.first().map(static_eval_expr);
                if let Some(val) = first_val {
                    match call.name.as_str() {
                        "package_name" => sf.package_name = Some(val.to_display_string()),
                        "json_key" => sf.json_key = Some(val.to_display_string()),
                        "json_key_data" => sf.json_key_data = Some(val.to_display_string()),
                        "track" => sf.track = Some(val.to_display_string()),
                        "rollout" => sf.rollout = Some(val.to_display_string()),
                        "metadata_path" => sf.metadata_path = Some(val.to_display_string()),
                        "aab" => sf.aab = Some(val.to_display_string()),
                        "apk" => sf.apk = Some(val.to_display_string()),
                        "mapping" => sf.mapping = Some(val.to_display_string()),
                        "release_status" => sf.release_status = Some(val.to_display_string()),
                        "in_app_update_priority" => sf.in_app_update_priority = val.as_i64(),
                        "skip_upload_apk" => sf.skip_upload_apk = val.as_bool(),
                        "skip_upload_aab" => sf.skip_upload_aab = val.as_bool(),
                        "skip_upload_metadata" => sf.skip_upload_metadata = val.as_bool(),
                        "skip_upload_images" => sf.skip_upload_images = val.as_bool(),
                        "skip_upload_screenshots" => sf.skip_upload_screenshots = val.as_bool(),
                        other => {
                            sf.extra.insert(other.to_string(), val);
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Supplyfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(sf)
    }

    fn parse_snapfile(&mut self) -> Result<Snapfile, FastlaneError> {
        let mut sf = Snapfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                let first_val = call.positional.first().map(static_eval_expr);
                if let Some(val) = first_val {
                    match call.name.as_str() {
                        "devices" => sf.devices = value_to_string_list(val),
                        "languages" => sf.languages = value_to_string_list(val),
                        "scheme" => sf.scheme = Some(val.to_display_string()),
                        "workspace" => sf.workspace = Some(val.to_display_string()),
                        "project" => sf.project = Some(val.to_display_string()),
                        "output_directory" => sf.output_directory = Some(val.to_display_string()),
                        "clear_previous_screenshots" => {
                            sf.clear_previous_screenshots = val.as_bool()
                        }
                        "override_status_bar" => sf.override_status_bar = val.as_bool(),
                        "concurrent_simulators" => sf.concurrent_simulators = val.as_bool(),
                        "dark_mode" => sf.dark_mode = val.as_bool(),
                        "reinstall_app" => sf.reinstall_app = val.as_bool(),
                        other => {
                            sf.extra.insert(other.to_string(), val);
                        }
                    }
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Snapfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(sf)
    }

    fn parse_pluginfile(&mut self) -> Result<Pluginfile, FastlaneError> {
        let mut pf = Pluginfile::default();
        self.skip_newlines();
        while !matches!(self.peek(), TokenKind::Eof) {
            let before_pos = self.pos;
            let stmt = self.parse_stmt()?;
            if let Stmt::Call(call) = stmt {
                match call.name.as_str() {
                    "source" => {
                        if let Some(first) = call.positional.first() {
                            pf.sources.push(static_eval_expr(first).to_display_string());
                        }
                    }
                    "gem" => {
                        if let Some(first) = call.positional.first() {
                            let name = static_eval_expr(first).to_display_string();
                            let version = call
                                .positional
                                .get(1)
                                .map(|e| static_eval_expr(e).to_display_string());
                            let git = call
                                .kwargs
                                .get("git")
                                .map(|e| static_eval_expr(e).to_display_string());
                            let branch = call
                                .kwargs
                                .get("branch")
                                .map(|e| static_eval_expr(e).to_display_string());
                            let path = call
                                .kwargs
                                .get("path")
                                .map(|e| static_eval_expr(e).to_display_string());
                            pf.plugins.push(PluginSpec {
                                name,
                                version,
                                git,
                                branch,
                                path,
                            });
                        }
                    }
                    _ => {}
                }
            }
            if self.pos == before_pos {
                let span = self.current_span();
                return Err(FastlaneError::ParseError {
                    line: span.line,
                    column: span.column,
                    message: format!("unexpected token in Pluginfile: {:?}", self.peek()),
                });
            }
            self.skip_newlines();
        }
        Ok(pf)
    }
}

fn value_to_string_list(val: Value) -> Vec<String> {
    match val {
        Value::Array(items) => items.iter().map(Value::to_display_string).collect(),
        other => vec![other.to_display_string()],
    }
}

pub(crate) fn static_eval_expr(expr: &Expr) -> Value {
    match expr {
        Expr::String(s) | Expr::Symbol(s) => Value::String(s.clone()),
        Expr::InterpolatedString(parts) => {
            let mut out = String::new();
            for p in parts {
                match p {
                    StringPart::Literal(l) => out.push_str(l),
                    StringPart::Expr(e) => out.push_str(&static_eval_expr(e).to_display_string()),
                }
            }
            Value::String(out)
        }
        Expr::Int(n) => Value::Int(*n),
        Expr::Bool(b) => Value::Bool(*b),
        Expr::Nil => Value::Null,
        Expr::Array(items) => Value::Array(items.iter().map(static_eval_expr).collect()),
        Expr::Hash(pairs) => {
            let mut map = BTreeMap::new();
            for (k, v) in pairs {
                map.insert(static_eval_expr(k).to_display_string(), static_eval_expr(v));
            }
            Value::Map(map)
        }
        Expr::EnvVar(k) => Value::String(format!("${{{k}}}")),
        Expr::Ident(id) => Value::String(id.clone()),
        Expr::ConstPath { name, .. } => Value::String(name.clone()),
        Expr::BinaryOr { left, right } => {
            let lv = static_eval_expr(left);
            if lv.is_truthy() {
                lv
            } else {
                static_eval_expr(right)
            }
        }
        Expr::BinaryEq {
            left,
            right,
            negated,
        } => {
            let eq = static_eval_expr(left) == static_eval_expr(right);
            Value::Bool(if *negated { !eq } else { eq })
        }
        Expr::Index { .. } | Expr::Call(_) => Value::Null,
    }
}
