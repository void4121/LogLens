//! Reads the first sheet with data from an Excel workbook (.xlsx).
use calamine::{Data, Reader, Xlsx};
use std::io::Cursor;

/// The rows of one sheet as text. The first row holds the column names.
pub struct Sheet {
    pub rows: Vec<Vec<String>>,
    /// Other sheets that hold data and were not read.
    pub unread: Vec<String>,
}

/// Explains files that are neither text nor a workbook, instead of importing them as unreadable events.
pub fn refuse_packed(data: &[u8]) -> Result<(), String> {
    let advice = if data.starts_with(b"PK\x03\x04") || data.starts_with(&[0x1F, 0x8B]) {
        "This file is compressed. Extract it first, then import the files inside."
    } else if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        "This is an older Excel file or a password-protected one. Save it as .xlsx without a password, or as CSV."
    } else {
        return Ok(());
    };
    Err(advice.into())
}

/// Every .xlsx file is a ZIP archive that names its workbook part.
pub fn is_workbook(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04") && memchr::memmem::find(data, b"xl/workbook.xml").is_some()
}

fn text_of(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        // Excel dates are a day count without a time zone.
        Data::DateTime(date) if date.is_datetime() => {
            let (year, month, day, hour, minute, second, milli) = date.to_ymd_hms_milli();
            let time = format!("{hour:02}:{minute:02}:{second:02}.{milli:03}");
            // Less than one day is a time without a date, for a file with those in two columns.
            if date.as_f64() < 1.0 {
                return time;
            }
            format!("{year:04}-{month:02}-{day:02} {time}")
        }
        other => other.to_string(),
    }
}

pub fn read(data: &[u8]) -> Result<Sheet, String> {
    let failed = |error: calamine::XlsxError| format!("The Excel file could not be read: {error}");
    let mut book = Xlsx::new(Cursor::new(data)).map_err(failed)?;
    let mut sheet = Sheet {
        rows: vec![],
        unread: vec![],
    };
    for name in book.sheet_names() {
        let range = book.worksheet_range(&name).map_err(failed)?;
        let rows: Vec<Vec<String>> = range
            .rows()
            .map(|row| row.iter().map(text_of).collect::<Vec<_>>())
            .filter(|row| row.iter().any(|cell| !cell.trim().is_empty()))
            .collect();
        if rows.is_empty() {
            continue;
        }
        if sheet.rows.is_empty() {
            sheet.rows = rows;
        } else {
            sheet.unread.push(name);
        }
    }
    Ok(sheet)
}

#[cfg(test)]
mod tests {
    use crate::parse::{parse_file, ImportOptions};
    use std::io::Write;

    /// A workbook with an empty sheet, a sheet of events and a sheet of notes.
    fn workbook() -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
        let main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let package = "http://schemas.openxmlformats.org/package/2006/relationships";
        let text = |cell: &str, value: &str| {
            format!(r#"<c r="{cell}" t="inlineStr"><is><t>{value}</t></is></c>"#)
        };
        let sheet = |rows: String| {
            format!(r#"<worksheet xmlns="{main}"><sheetData>{rows}</sheetData></worksheet>"#)
        };
        let names = ["Blank", "Results", "Notes"];
        let sheets: String = (1..=3)
            .map(|n| {
                format!(
                    r#"<sheet name="{}" sheetId="{n}" r:id="rId{n}"/>"#,
                    names[n - 1]
                )
            })
            .collect();
        let links: String = (1..=3)
            .map(|n| format!(r#"<Relationship Id="rId{n}" Type="{rel}/worksheet" Target="worksheets/sheet{n}.xml"/>"#))
            .collect();
        let header = text("A1", "Timestamp")
            + &text("B1", "AccountUpn")
            + &text("C1", "ActionType")
            + &text("D1", "Port");
        // 46331.385416667 is 2026-11-05 09:15 as a day count.
        let row = r#"<c r="A2" s="1"><v>46331.385416667</v></c>"#.to_string()
            + &text("B2", "ana@example.org")
            + &text("C2", "LogonSuccess")
            + r#"<c r="D2"><v>443</v></c>"#;
        for (name, content) in [
            (
                "_rels/.rels",
                format!(
                    r#"<Relationships xmlns="{package}"><Relationship Id="rId1" Type="{rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>"#
                ),
            ),
            (
                "xl/workbook.xml",
                format!(
                    r#"<workbook xmlns="{main}" xmlns:r="{rel}"><sheets>{sheets}</sheets></workbook>"#
                ),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                format!(
                    r#"<Relationships xmlns="{package}">{links}<Relationship Id="rId9" Type="{rel}/styles" Target="styles.xml"/></Relationships>"#
                ),
            ),
            (
                "xl/styles.xml",
                format!(
                    r#"<styleSheet xmlns="{main}"><cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="22"/></cellXfs></styleSheet>"#
                ),
            ),
            ("xl/worksheets/sheet1.xml", sheet(String::new())),
            (
                "xl/worksheets/sheet2.xml",
                sheet(format!(
                    r#"<row r="1">{header}</row><row r="2">{row}</row>"#
                )),
            ),
            (
                "xl/worksheets/sheet3.xml",
                sheet(format!(r#"<row r="1">{}</row>"#, text("A1", "note"))),
            ),
        ] {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(content.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn workbooks_become_events_and_dates_have_no_zone() {
        let options = ImportOptions::default();
        let parsed = parse_file("hunting.xlsx", &workbook(), &options, "src", &mut 0).unwrap();
        assert_eq!(parsed.events.len(), 1);
        let event = &parsed.events[0];
        assert_eq!(event.log_type.as_ref(), "defender");
        assert_eq!(event.ts, Some(1_793_870_100_000));
        assert_eq!(parsed.unknown_zone, 1);
        assert_eq!(event.actor, "ana@example.org");
        assert_eq!(event.fields["Port"], "443");
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("Not read: Notes")));
    }

    #[test]
    fn compressed_and_old_excel_files_are_refused() {
        for start in [
            &b"PK\x03\x04rest"[..],
            &[0x1F, 0x8B, 8],
            &[0xD0, 0xCF, 0x11, 0xE0],
        ] {
            assert!(parse_file("a.csv", start, &ImportOptions::default(), "src", &mut 0).is_err());
        }
    }
}
