//! CSV without surprises: faced with a misplaced quote it names the line, it does not guess.

use std::collections::HashMap;

use crate::error::{BadFile, CoreError, CoreResult};

/// A row, by column name in lowercase.
pub(super) struct Row(HashMap<String, String>);

impl Row {
    /// What the column says, if it says anything.
    pub fn datum(&self, column: &str) -> Option<String> {
        let v = self.0.get(column)?;
        (!v.trim().is_empty()).then(|| v.clone())
    }

    /// The first one that has something.
    pub fn first_of(&self, columns: &[&str]) -> Option<String> {
        columns.iter().find_map(|c| self.datum(c))
    }
}

pub(super) struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    /// Lines with more values than columns: which is which is unknown.
    pub long_lines: Vec<usize>,
}

impl Table {
    pub fn has(&self, columns: &[&str]) -> bool {
        columns.iter().all(|c| self.columns.iter().any(|d| d == c))
    }
}

pub(super) fn read(text: &str) -> CoreResult<Table> {
    let mut lines = records(text)?.into_iter();
    let (_, header) = lines.next().ok_or(CoreError::BadFile(BadFile::Unknown))?;
    let columns: Vec<String> = header.iter().map(|c| c.trim().to_lowercase()).collect();
    let mut rows = Vec::new();
    let mut long_lines = Vec::new();
    for (line, r) in lines {
        if r.iter().skip(columns.len()).any(|v| !v.is_empty()) {
            long_lines.push(line);
            continue;
        }
        rows.push(Row(columns.iter().cloned().zip(r).collect()));
    }
    Ok(Table {
        columns,
        rows,
        long_lines,
    })
}

/// The rows that are not empty, with the line each one starts on. Line breaks inside a value are
/// normalised to `\n`.
pub(super) fn records(text: &str) -> CoreResult<Vec<(usize, Vec<String>)>> {
    #[derive(PartialEq)]
    enum State {
        FieldStart,
        Bare,
        Quotes,
        AfterQuotes,
    }
    let mut all = Vec::new();
    let (mut row, mut datum, mut state) = (Vec::new(), String::new(), State::FieldStart);
    let (mut line, mut starts) = (1, 1);
    let mut letters = text.chars().peekable();
    loop {
        let c = match letters.next() {
            Some('\r') => {
                letters.next_if_eq(&'\n');
                Some('\n')
            }
            c => c,
        };
        if state == State::Quotes {
            match c {
                None => return Err(CoreError::BadFile(BadFile::Line(starts))),
                Some('"') if letters.next_if_eq(&'"').is_some() => datum.push('"'),
                Some('"') => state = State::AfterQuotes,
                Some(c) => {
                    line += usize::from(c == '\n');
                    datum.push(c);
                }
            }
            continue;
        }
        match c {
            Some(',') => {
                row.push(std::mem::take(&mut datum));
                state = State::FieldStart;
            }
            None | Some('\n') => {
                row.push(std::mem::take(&mut datum));
                if row.iter().any(|d| !d.trim().is_empty()) {
                    all.push((starts, std::mem::take(&mut row)));
                }
                row.clear();
                state = State::FieldStart;
                line += 1;
                starts = line;
                if c.is_none() {
                    return Ok(all);
                }
            }
            Some('"') if state == State::FieldStart => state = State::Quotes,
            Some(_) if state == State::AfterQuotes => {
                return Err(CoreError::BadFile(BadFile::Line(starts)));
            }
            Some(c) => {
                state = State::Bare;
                datum.push(c);
            }
        }
    }
}

pub(super) fn write<'a>(data: impl IntoIterator<Item = &'a str>) -> String {
    let data: Vec<String> = data.into_iter().map(in_quotes).collect();
    data.join(",")
}

fn in_quotes(d: &str) -> String {
    let odd = d.contains([',', '"', '\n', '\r']) || d.trim() != d;
    if odd {
        format!("\"{}\"", d.replace('"', "\"\""))
    } else {
        d.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let data = [
            "a,b",
            "",
            " with spaces ",
            "\"",
            "one\ntwo",
            "ñ€😀",
            "\"\"\"",
            "=1+1",
        ];
        let text = format!("x\r\n{}\r\n\r\n", write(data));
        let r = records(&text).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[1], (2, data.map(str::to_owned).to_vec()));
    }

    #[test]
    fn a_misplaced_quote_does_not_eat_rows() {
        for (text, line) in [
            ("a,b\n1,2\n\"3,4\n5,6\n", 3),
            ("a,b\n\"1\"x,2\n", 2),
            ("a\n\"one\ntwo\"\n\"three", 4),
        ] {
            assert!(
                matches!(records(text), Err(CoreError::BadFile(BadFile::Line(l))) if l == line)
            );
        }
        // In the middle of a bare value it is one more character.
        assert_eq!(records("a\"b,c").unwrap()[0].1, ["a\"b", "c"]);
    }

    #[test]
    fn rows_of_another_length() {
        let t = read("A,B\n1\n1,2,\n1,2,3\n").unwrap();
        assert_eq!((t.rows.len(), t.long_lines), (2, vec![4]));
        assert!(t.rows[0].datum("b").is_none());
        assert_eq!(t.rows[1].datum("b").as_deref(), Some("2"));
    }
}
