use std::io::{self, Read};

/// Decode chunks like String::from_utf8_lossy, retaining incomplete code points between reads.
pub fn visit_text(
    mut reader: impl Read,
    mut visit: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = [0; 8192];
    let mut pending = 0;
    loop {
        let count = match reader.read(&mut buffer[pending..]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            if pending != 0 {
                visit("�")?;
            }
            return Ok(());
        }

        let end = pending + count;
        let mut rest = &buffer[..end];
        pending = 0;
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(text) => {
                    visit(text)?;
                    break;
                }
                Err(error) => {
                    let (valid, invalid) = rest.split_at(error.valid_up_to());
                    if !valid.is_empty() {
                        visit(std::str::from_utf8(valid).expect("validated UTF-8 prefix"))?;
                    }
                    if let Some(length) = error.error_len() {
                        visit("�")?;
                        rest = &invalid[length..];
                    } else {
                        pending = invalid.len();
                        buffer.copy_within(end - pending..end, 0);
                        break;
                    }
                }
            }
        }
    }
}

const LINE_PREVIEW_BYTES: usize = 8192;
const LINE_TAIL_BYTES: usize = 32;

#[derive(Default)]
pub struct OutputLine {
    head: String,
    tail: Vec<u8>,
    truncated: bool,
    has_separator: bool,
    meaningful_overflow: bool,
}

impl OutputLine {
    pub fn text(&self) -> &str {
        &self.head
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn tail(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.tail)
    }

    pub fn has_clamav_detection(&self) -> bool {
        self.has_separator && self.tail.ends_with(b" FOUND") && !self.tail.ends_with(b": FOUND")
    }

    fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let bytes = text.as_bytes();
        self.has_separator |=
            (self.tail.ends_with(b":") && bytes.starts_with(b" ")) || text.contains(": ");
        if bytes.len() >= LINE_TAIL_BYTES {
            self.tail.clear();
            self.tail
                .extend_from_slice(&bytes[bytes.len() - LINE_TAIL_BYTES..]);
        } else {
            let excess = (self.tail.len() + bytes.len()).saturating_sub(LINE_TAIL_BYTES);
            self.tail.drain(..excess);
            self.tail.extend_from_slice(bytes);
        }
        if self.truncated {
            self.meaningful_overflow |= !text.trim().is_empty();
        } else {
            let available = LINE_PREVIEW_BYTES - self.head.len();
            let mut end = available.min(text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            self.head.push_str(&text[..end]);
            self.truncated = end < text.len();
            self.meaningful_overflow = !text[end..].trim().is_empty();
        }
    }

    fn finish(&mut self, newline: bool, trim_edges: bool, visit: &mut impl FnMut(&Self)) {
        if newline && self.tail.ends_with(b"\r") {
            self.tail.pop();
            if !self.truncated {
                self.head.pop();
            }
        }
        if trim_edges {
            self.head.truncate(self.head.trim_end().len());
            self.truncated = self.meaningful_overflow;
        }
        visit(self);
        self.head.clear();
        self.tail.clear();
        self.truncated = false;
        self.has_separator = false;
        self.meaningful_overflow = false;
    }
}

/// Keep a bounded preview and the suffix even for lines without a newline in the read buffer.
pub fn visit_lines(
    reader: impl Read,
    trim_edges: bool,
    mut visit: impl FnMut(&OutputLine),
) -> io::Result<()> {
    let mut line = OutputLine::default();
    visit_text(reader, |mut text| {
        while let Some((part, rest)) = text.split_once('\n') {
            let part = if trim_edges && line.head.is_empty() {
                part.trim_start()
            } else {
                part
            };
            line.push(part);
            line.finish(true, trim_edges, &mut visit);
            text = rest;
        }
        if trim_edges && line.head.is_empty() {
            text = text.trim_start();
        }
        line.push(text);
        Ok(())
    })?;
    if !line.head.is_empty() {
        line.finish(false, trim_edges, &mut visit);
    }
    Ok(())
}
