/// The number of lines shown around a secret, counting the line that holds it.
const NB_CONTEXT_LINES: usize = 3;

/// A secret found in a document.
pub struct Secret {
    /// The name of the detector that found the secret.
    pub detector_display_name: String,
    /// Where the secret appears in the document.
    pub matches: Vec<ExtendedMatch>,
    /// Why the secret does not fail the scan, if it does not.
    pub ignore_reason: Option<IgnoreReason>,
}

/// One part of a secret, with the lines of the document around it.
pub struct ExtendedMatch {
    /// The kind of value, as the detector names it.
    pub match_type: String,
    /// The matched text.
    pub value: String,
    /// The position of the match in the document, if it is known.
    pub span: Option<MatchSpan>,
    /// The lines before the first line of the match.
    pub lines_before_secret: Vec<String>,
    /// The lines that hold the match.
    pub lines_with_secret: Vec<String>,
    /// The lines after the last line of the match.
    pub lines_after_secret: Vec<String>,
}

/// The position of a match, as 0-based line indices and character columns.
///
/// Columns count characters, not bytes. `column_end` is the column after the last
/// character of the match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchSpan {
    pub line_start: usize,
    pub line_end: usize,
    pub column_start: usize,
    pub column_end: usize,
}

/// Why a secret does not fail the scan.
pub struct IgnoreReason {
    pub kind: IgnoreKind,
    pub detail: Option<String>,
}

/// The kinds of reasons for which a secret does not fail the scan.
pub enum IgnoreKind {
    NotIntroduced,
    BackendExcluded,
    IgnoredMatch,
    IgnoredDetector,
    KnownSecret,
}

impl ExtendedMatch {
    /// Returns the match of `value` at the character `indices` of the document made
    /// of `lines`, with the lines around it.
    pub fn new(
        match_type: String,
        value: String,
        lines: &[&str],
        indices: Option<(usize, usize)>,
    ) -> Self {
        let span = indices.and_then(|(start, end)| MatchSpan::new(lines, start, end));
        let owned = |lines: &[&str]| lines.iter().map(ToString::to_string).collect();
        let (before, with, after) = match span {
            Some(span) => (
                owned(
                    &lines[span.line_start.saturating_sub(NB_CONTEXT_LINES - 1)..span.line_start],
                ),
                owned(&lines[span.line_start..=span.line_end]),
                owned(&lines[span.line_end + 1..lines.len().min(span.line_end + NB_CONTEXT_LINES)]),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            match_type,
            value,
            span,
            lines_before_secret: before,
            lines_with_secret: with,
            lines_after_secret: after,
        }
    }
}

impl MatchSpan {
    /// Returns the position of the characters from `index_start` to `index_end`,
    /// both included, in the document made of `lines`. The indices count characters,
    /// not bytes.
    pub fn new(lines: &[&str], index_start: usize, index_end: usize) -> Option<Self> {
        let mut offset = 0;
        let mut start = None;
        for (number, line) in lines.iter().enumerate() {
            let length = line.chars().count() + 1;
            if start.is_none() && index_start < offset + length {
                start = Some((number, index_start - offset));
            }
            if let Some((line_start, column_start)) = start
                && index_end <= offset + length
            {
                return Some(Self {
                    line_start,
                    line_end: number,
                    column_start,
                    column_end: index_end.checked_sub(offset)? + 1,
                });
            }
            offset += length;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    const LINES: [&str; 7] = ["1", "2", "3", "4", "5", "6", "7"];

    /// GIVEN a document and the character indices of a match
    /// WHEN the position of the match is computed
    /// THEN it has the lines and character columns of the match, with the end column
    /// after its last character.
    #[parameterized(
        first_line = { &["key = abc"], 6, 8, (0, 0, 6, 9) },
        second_line = { &["a", "token"], 2, 6, (1, 1, 0, 5) },
        across_lines = { &["ab", "cd", "ef"], 1, 4, (0, 1, 1, 2) },
        multibyte_characters = { &["é = abc"], 4, 6, (0, 0, 4, 7) },
    )]
    fn a_match_span_has_the_lines_and_columns_of_the_match(
        lines: &[&str],
        index_start: usize,
        index_end: usize,
        expected: (usize, usize, usize, usize),
    ) {
        let (line_start, line_end, column_start, column_end) = expected;

        assert_eq!(
            MatchSpan::new(lines, index_start, index_end),
            Some(MatchSpan {
                line_start,
                line_end,
                column_start,
                column_end,
            })
        );
    }

    /// GIVEN character indices beyond the end of a document
    /// WHEN the position of the match is computed
    /// THEN there is none.
    #[parameterized(
        start_out_of_bounds = { 99, 100 },
        end_out_of_bounds = { 0, 99 },
    )]
    fn a_match_span_beyond_the_document_is_none(index_start: usize, index_end: usize) {
        assert_eq!(MatchSpan::new(&["hello"], index_start, index_end), None);
    }

    /// GIVEN a match on a line at the start, the middle or the end of a document
    /// WHEN the extended match is built
    /// THEN it holds at most two lines before and two lines after the match.
    #[parameterized(
        first_line = { 0, &[], &["2", "3"] },
        middle_line = { 3, &["2", "3"], &["5", "6"] },
        last_line = { 6, &["5", "6"], &[] },
    )]
    fn an_extended_match_holds_the_lines_around_the_match(
        line: usize,
        before: &[&str],
        after: &[&str],
    ) {
        let index = line * 2;

        let extended_match = ExtendedMatch::new(
            "token".to_string(),
            LINES[line].to_string(),
            &LINES,
            Some((index, index)),
        );

        assert_eq!(extended_match.lines_before_secret, before);
        assert_eq!(extended_match.lines_with_secret, [LINES[line]]);
        assert_eq!(extended_match.lines_after_secret, after);
    }

    /// GIVEN a match without indices
    /// WHEN the extended match is built
    /// THEN it has no position and no lines.
    #[test]
    fn an_extended_match_without_indices_has_no_lines() {
        let extended_match =
            ExtendedMatch::new("token".to_string(), "abc".to_string(), &LINES, None);

        assert_eq!(extended_match.span, None);
        assert!(extended_match.lines_with_secret.is_empty());
    }
}
