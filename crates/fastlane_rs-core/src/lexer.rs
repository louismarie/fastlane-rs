use crate::ast::Span;
use crate::error::FastlaneError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Symbol(String),
    KeywordLabel(String),
    StringLit(String),
    InterpString(Vec<RawStringSegment>),
    Int(i64),
    Bool(bool),
    Nil,
    Do,
    End,
    If,
    Else,
    Elsif,
    Unless,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    FatArrow,
    Pipe,
    OrOr,
    Dot,
    Assign,
    EqEq,
    NotEq,
    ColonColon,
    Newline,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawStringSegment {
    Literal(String),
    Code(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub fn tokenize(input: &str) -> Result<Vec<Token>, FastlaneError> {
    let chars: Vec<char> = input.chars().collect();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::new();

    while let Some(&ch) = chars.get(pos) {
        let span = Span { line, column: col };

        if ch == ' ' || ch == '\t' || ch == '\r' {
            pos += 1;
            col += 1;
            continue;
        }

        if ch == '\n' {
            tokens.push(Token {
                kind: TokenKind::Newline,
                span,
            });
            pos += 1;
            line += 1;
            col = 1;
            continue;
        }

        if ch == '#' {
            while let Some(&c) = chars.get(pos) {
                if c == '\n' {
                    break;
                }
                pos += 1;
                col += 1;
            }
            continue;
        }

        if ch == '"' {
            let (kind, next_pos, next_line, next_col) = lex_double_quoted(&chars, pos, line, col)?;
            tokens.push(Token { kind, span });
            pos = next_pos;
            line = next_line;
            col = next_col;
            continue;
        }

        if ch == '\'' {
            let (lit, next_pos, next_line, next_col) = lex_single_quoted(&chars, pos, line, col)?;
            tokens.push(Token {
                kind: TokenKind::StringLit(lit),
                span,
            });
            pos = next_pos;
            line = next_line;
            col = next_col;
            continue;
        }

        if ch == ':' {
            if chars.get(pos + 1) == Some(&':') {
                tokens.push(Token {
                    kind: TokenKind::ColonColon,
                    span,
                });
                pos += 2;
                col += 2;
                continue;
            }
            if let Some(&next_ch) = chars.get(pos + 1) {
                if is_ident_start(next_ch) {
                    pos += 1;
                    col += 1;
                    let mut sym = String::new();
                    while let Some(&c) = chars.get(pos) {
                        if is_ident_continue(c) {
                            sym.push(c);
                            pos += 1;
                            col += 1;
                        } else {
                            break;
                        }
                    }
                    tokens.push(Token {
                        kind: TokenKind::Symbol(sym),
                        span,
                    });
                    continue;
                }
            }
            return Err(FastlaneError::LexError {
                line,
                column: col,
                message: "unexpected ':'".to_string(),
            });
        }

        if ch == '-' {
            if let Some(&next_ch) = chars.get(pos + 1) {
                if next_ch.is_ascii_digit() {
                    let (n, next_pos, next_col) = lex_int(&chars, pos, line, col)?;
                    tokens.push(Token {
                        kind: TokenKind::Int(n),
                        span,
                    });
                    pos = next_pos;
                    col = next_col;
                    continue;
                }
            }
            return Err(FastlaneError::LexError {
                line,
                column: col,
                message: "unexpected '-'".to_string(),
            });
        }

        if ch.is_ascii_digit() {
            let (n, next_pos, next_col) = lex_int(&chars, pos, line, col)?;
            tokens.push(Token {
                kind: TokenKind::Int(n),
                span,
            });
            pos = next_pos;
            col = next_col;
            continue;
        }

        if is_ident_start(ch) {
            let mut ident = String::new();
            while let Some(&c) = chars.get(pos) {
                if is_ident_continue(c) {
                    ident.push(c);
                    pos += 1;
                    col += 1;
                } else {
                    break;
                }
            }
            // Ruby method names can end with `!` or `?` (e.g. `UI.user_error!`, `is_ci?`)
            if let Some(&suffix) = chars.get(pos) {
                if suffix == '!' || suffix == '?' {
                    // Do not swallow `!=`
                    if !(suffix == '!' && chars.get(pos + 1) == Some(&'=')) {
                        ident.push(suffix);
                        pos += 1;
                        col += 1;
                    }
                }
            }
            // Check for keyword label `ident:` (not `::`)
            if chars.get(pos) == Some(&':') && chars.get(pos + 1) != Some(&':') {
                pos += 1;
                col += 1;
                tokens.push(Token {
                    kind: TokenKind::KeywordLabel(ident),
                    span,
                });
                continue;
            }
            let kind = match ident.as_str() {
                "do" => TokenKind::Do,
                "end" => TokenKind::End,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "elsif" => TokenKind::Elsif,
                "unless" => TokenKind::Unless,
                "true" => TokenKind::Bool(true),
                "false" => TokenKind::Bool(false),
                "nil" => TokenKind::Nil,
                _ => TokenKind::Ident(ident),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        match ch {
            '(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    span,
                });
                pos += 1;
                col += 1;
            }
            ')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    span,
                });
                pos += 1;
                col += 1;
            }
            '[' => {
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    span,
                });
                pos += 1;
                col += 1;
            }
            ']' => {
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    span,
                });
                pos += 1;
                col += 1;
            }
            '{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    span,
                });
                pos += 1;
                col += 1;
            }
            '}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    span,
                });
                pos += 1;
                col += 1;
            }
            ',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    span,
                });
                pos += 1;
                col += 1;
            }
            '.' => {
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    span,
                });
                pos += 1;
                col += 1;
            }
            '|' => {
                if chars.get(pos + 1) == Some(&'|') {
                    tokens.push(Token {
                        kind: TokenKind::OrOr,
                        span,
                    });
                    pos += 2;
                    col += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Pipe,
                        span,
                    });
                    pos += 1;
                    col += 1;
                }
            }
            '=' => {
                if chars.get(pos + 1) == Some(&'>') {
                    tokens.push(Token {
                        kind: TokenKind::FatArrow,
                        span,
                    });
                    pos += 2;
                    col += 2;
                } else if chars.get(pos + 1) == Some(&'=') {
                    tokens.push(Token {
                        kind: TokenKind::EqEq,
                        span,
                    });
                    pos += 2;
                    col += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Assign,
                        span,
                    });
                    pos += 1;
                    col += 1;
                }
            }
            '!' => {
                if chars.get(pos + 1) == Some(&'=') {
                    tokens.push(Token {
                        kind: TokenKind::NotEq,
                        span,
                    });
                    pos += 2;
                    col += 2;
                } else {
                    return Err(FastlaneError::LexError {
                        line,
                        column: col,
                        message: "unexpected '!'".to_string(),
                    });
                }
            }
            ';' => {
                tokens.push(Token {
                    kind: TokenKind::Newline,
                    span,
                });
                pos += 1;
                col += 1;
            }
            other => {
                return Err(FastlaneError::LexError {
                    line,
                    column: col,
                    message: format!("unexpected character '{other}'"),
                });
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span { line, column: col },
    });
    Ok(tokens)
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn lex_int(
    chars: &[char],
    start: usize,
    line: usize,
    start_col: usize,
) -> Result<(i64, usize, usize), FastlaneError> {
    let mut pos = start;
    let mut col = start_col;
    let mut raw = String::new();
    if chars.get(pos) == Some(&'-') {
        raw.push('-');
        pos += 1;
        col += 1;
    }
    while let Some(&c) = chars.get(pos) {
        if c.is_ascii_digit() {
            raw.push(c);
            pos += 1;
            col += 1;
        } else if c == '_' {
            pos += 1;
            col += 1;
        } else {
            break;
        }
    }
    let parsed = raw.parse::<i64>().map_err(|_| FastlaneError::LexError {
        line,
        column: start_col,
        message: format!("invalid integer literal '{raw}'"),
    })?;
    Ok((parsed, pos, col))
}

fn lex_single_quoted(
    chars: &[char],
    start: usize,
    start_line: usize,
    start_col: usize,
) -> Result<(String, usize, usize, usize), FastlaneError> {
    let mut pos = start + 1;
    let mut line = start_line;
    let mut col = start_col + 1;
    let mut out = String::new();

    while let Some(&c) = chars.get(pos) {
        if c == '\'' {
            return Ok((out, pos + 1, line, col + 1));
        }
        if c == '\\' {
            if let Some(&esc) = chars.get(pos + 1) {
                match esc {
                    '\'' => out.push('\''),
                    '\\' => out.push('\\'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                pos += 2;
                col += 2;
                continue;
            }
        }
        if c == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        out.push(c);
        pos += 1;
    }

    Err(FastlaneError::LexError {
        line: start_line,
        column: start_col,
        message: "unterminated single-quoted string".to_string(),
    })
}

fn lex_double_quoted(
    chars: &[char],
    start: usize,
    start_line: usize,
    start_col: usize,
) -> Result<(TokenKind, usize, usize, usize), FastlaneError> {
    let mut pos = start + 1;
    let mut line = start_line;
    let mut col = start_col + 1;
    let mut segments: Vec<RawStringSegment> = Vec::new();
    let mut current = String::new();
    let mut has_interp = false;

    while let Some(&c) = chars.get(pos) {
        if c == '"' {
            pos += 1;
            col += 1;
            if has_interp {
                if !current.is_empty() {
                    segments.push(RawStringSegment::Literal(current));
                }
                return Ok((TokenKind::InterpString(segments), pos, line, col));
            }
            return Ok((TokenKind::StringLit(current), pos, line, col));
        }

        if c == '\\' {
            if let Some(&esc) = chars.get(pos + 1) {
                match esc {
                    '"' => current.push('"'),
                    '\\' => current.push('\\'),
                    'n' => current.push('\n'),
                    'r' => current.push('\r'),
                    't' => current.push('\t'),
                    '#' => current.push('#'),
                    other => {
                        current.push('\\');
                        current.push(other);
                    }
                }
                pos += 2;
                col += 2;
                continue;
            }
        }

        if c == '#' && chars.get(pos + 1) == Some(&'{') {
            has_interp = true;
            if !current.is_empty() {
                segments.push(RawStringSegment::Literal(std::mem::take(&mut current)));
            }
            pos += 2;
            col += 2;
            let mut depth = 1usize;
            let mut expr_src = String::new();
            let mut in_dq = false;
            let mut in_sq = false;

            while let Some(&ic) = chars.get(pos) {
                if !in_sq && ic == '"' {
                    in_dq = !in_dq;
                } else if !in_dq && ic == '\'' {
                    in_sq = !in_sq;
                } else if !in_dq && !in_sq {
                    if ic == '{' {
                        depth += 1;
                    } else if ic == '}' {
                        depth -= 1;
                        if depth == 0 {
                            pos += 1;
                            col += 1;
                            break;
                        }
                    }
                }
                if ic == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                expr_src.push(ic);
                pos += 1;
            }

            if depth != 0 {
                return Err(FastlaneError::LexError {
                    line: start_line,
                    column: start_col,
                    message: "unterminated string interpolation '#{'".to_string(),
                });
            }
            segments.push(RawStringSegment::Code(expr_src));
            continue;
        }

        if c == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        current.push(c);
        pos += 1;
    }

    Err(FastlaneError::LexError {
        line: start_line,
        column: start_col,
        message: "unterminated double-quoted string".to_string(),
    })
}
