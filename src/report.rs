//! DOCX export. Re-uses the customer template package (logo, headers, footers, styles, bullet
//! definitions) and regenerates only the document body from the case data.
use crate::{
    integrity::{self, Integrity},
    Case, TimeMarks,
};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

/// XML 1.0 forbids most control characters even when escaped, and Word refuses the whole file.
pub(crate) fn valid_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{FFFD}' | '\u{10000}'..)
}
fn esc(s: &str) -> String {
    s.chars()
        .filter(|c| valid_xml_char(*c))
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
/// Escaped text for a run. Word ignores raw newlines, so each one becomes a line break.
fn run_text(t: &str) -> String {
    t.replace("\r\n", "\n")
        .split(['\n', '\r'])
        .map(|line| format!("<w:t xml:space=\"preserve\">{}</w:t>", esc(line)))
        .collect::<Vec<_>>()
        .join("<w:br/>")
}
fn run(t: &str, bold: bool, hl: bool, sz: u32) -> String {
    format!(
        "<w:r><w:rPr>{}<w:sz w:val=\"{sz}\"/><w:szCs w:val=\"{sz}\"/>{}</w:rPr>{}</w:r>",
        if bold { "<w:b/>" } else { "" },
        if hl {
            "<w:highlight w:val=\"yellow\"/>"
        } else {
            ""
        },
        run_text(t)
    )
}
fn run_color(t: &str, bold: bool, color: &str, sz: u32) -> String {
    format!(
        "<w:r><w:rPr>{}<w:color w:val=\"{color}\"/><w:sz w:val=\"{sz}\"/><w:szCs w:val=\"{sz}\"/></w:rPr>{}</w:r>",
        if bold { "<w:b/>" } else { "" },
        run_text(t)
    )
}
fn para(runs: &str) -> String {
    format!("<w:p>{runs}</w:p>")
}
fn bullet(num: u32, lvl: u8, runs: &str) -> String {
    format!("<w:p><w:pPr><w:pStyle w:val=\"ListParagraph\"/><w:numPr><w:ilvl w:val=\"{lvl}\"/><w:numId w:val=\"{num}\"/></w:numPr></w:pPr>{runs}</w:p>")
}
fn field<'a>(c: &'a Case, k: &str) -> &'a str {
    c.fields.get(k).map(|s| s.trim()).unwrap_or("")
}
fn summary_field(c: &Case, key: &str) -> String {
    let value = field(c, key);
    if matches!(
        key,
        "comp_user" | "origin_org" | "phish_title" | "phish_sender"
    ) {
        value
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
    } else {
        value.to_string()
    }
}
/// "text {key} more text" -> runs; empty fields become yellow-highlighted placeholders.
fn fill(c: &Case, tpl: &str) -> String {
    let mut out = String::new();
    for (i, part) in tpl.split('{').enumerate() {
        if i == 0 {
            out += &run(part, false, false, 20);
            continue;
        }
        let (key, rest) = part.split_once('}').unwrap_or((part, ""));
        let v = summary_field(c, key);
        out += &if v.is_empty() {
            run("Not provided", false, true, 20)
        } else {
            run(&v, false, false, 20)
        };
        out += &run(rest, false, false, 20);
    }
    para(&out)
}
fn heading(t: &str) -> String {
    format!(
        "<w:p><w:pPr><w:spacing w:before=\"180\" w:after=\"80\"/><w:keepNext/></w:pPr>{}</w:p>",
        run(t, true, false, 26)
    )
}
fn report_title(t: &str) -> String {
    format!(
        "<w:p><w:pPr><w:keepNext/></w:pPr>{}</w:p>",
        run(t, true, false, 36)
    )
}
fn phase_heading(t: &str) -> String {
    format!(
        "<w:p><w:pPr><w:spacing w:before=\"100\" w:after=\"30\"/><w:keepNext/></w:pPr>{}</w:p>",
        run(t, true, false, 20)
    )
}
fn lines(c: &Case, key: &str) -> Vec<String> {
    let source: Vec<String> = if matches!(c.response_mode.as_str(), "assisted" | "copilot") {
        c.response_attributes.get(key).cloned().unwrap_or_default()
    } else {
        field(c, key).lines().map(str::to_string).collect()
    };
    source
        .iter()
        .flat_map(|value| value.lines())
        .map(|l| {
            l.trim()
                .trim_start_matches(['-', '*', '•'])
                .trim()
                .to_string()
        })
        .filter(|l| !l.is_empty())
        .collect()
}
fn defang(s: &str) -> String {
    s.replace("http", "hxxp").replace('.', "[.]")
}
fn bullets(c: &Case, key: &str, num: u32) -> String {
    let ls = lines(c, key);
    if ls.is_empty() {
        return empty_content("No response details entered.");
    }
    ls.iter()
        .map(|l| bullet(num, 0, &run(l, false, false, 20)))
        .collect()
}
fn empty_content(text: &str) -> String {
    format!(
        "<w:p><w:pPr><w:spacing w:after=\"80\"/></w:pPr>{}</w:p>",
        run_color(text, false, "666666", 18)
    )
}
fn cell(w: u32, t: &str, head: bool) -> String {
    let shd = if head {
        "<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"D9E2F3\"/>"
    } else {
        ""
    };
    format!(
        "<w:tc><w:tcPr><w:tcW w:w=\"{w}\" w:type=\"dxa\"/>{shd}</w:tcPr><w:p>{}</w:p></w:tc>",
        run(t, head, false, 18)
    )
}
fn metadata_cell(label: &str, value: &str) -> String {
    format!(
        "<w:tc><w:tcPr><w:tcW w:w=\"4680\" w:type=\"dxa\"/><w:tcBorders><w:top w:val=\"single\" w:sz=\"4\" w:color=\"D9E2F3\"/><w:left w:val=\"single\" w:sz=\"4\" w:color=\"D9E2F3\"/><w:bottom w:val=\"single\" w:sz=\"4\" w:color=\"D9E2F3\"/><w:right w:val=\"single\" w:sz=\"4\" w:color=\"D9E2F3\"/></w:tcBorders></w:tcPr><w:p><w:pPr><w:spacing w:after=\"20\"/></w:pPr>{}</w:p><w:p><w:pPr><w:spacing w:after=\"60\"/></w:pPr>{}</w:p></w:tc>",
        run_color(&label.to_uppercase(), true, "4472C4", 16),
        run(value, true, false, 20)
    )
}

fn metadata_table(c: &Case) -> String {
    let fields = [
        ("district", "Customer / organization"),
        ("snow", "Ticket number"),
        ("date", "Report date"),
        ("status", "Case status"),
        ("owner", "Case owner"),
        ("severity", "Severity"),
    ];
    let present: Vec<_> = fields
        .iter()
        .filter_map(|(key, label)| {
            let value = field(c, key);
            (!value.is_empty()).then_some((*label, value))
        })
        .collect();
    if present.is_empty() {
        return empty_content("Case details not provided.");
    }
    let mut rows = String::new();
    for pair in present.chunks(2) {
        let left = metadata_cell(pair[0].0, pair[0].1);
        let right = pair
            .get(1)
            .map(|(label, value)| metadata_cell(label, value))
            .unwrap_or_else(|| metadata_cell("", ""));
        rows += &format!("<w:tr>{left}{right}</w:tr>");
    }
    format!(
        "<w:tbl><w:tblPr><w:tblW w:w=\"9360\" w:type=\"dxa\"/><w:tblLayout w:type=\"fixed\"/></w:tblPr><w:tblGrid><w:gridCol w:w=\"4680\"/><w:gridCol w:w=\"4680\"/></w:tblGrid>{rows}</w:tbl>"
    )
}
fn fmt_ts(t: Option<i64>) -> String {
    t.and_then(chrono::DateTime::from_timestamp_millis)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "unknown".into())
}
fn table(w: &[u32], head: &[&str], rows: Vec<Vec<String>>) -> String {
    let b =
        |n: &str| format!("<w:{n} w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"A6A6A6\"/>");
    let mut t = format!("<w:tbl><w:tblPr><w:tblW w:w=\"9360\" w:type=\"dxa\"/><w:tblBorders>{}{}{}{}{}{}</w:tblBorders><w:tblLayout w:type=\"fixed\"/></w:tblPr><w:tblGrid>{}</w:tblGrid>",
        b("top"), b("left"), b("bottom"), b("right"), b("insideH"), b("insideV"),
        w.iter().map(|x| format!("<w:gridCol w:w=\"{x}\"/>")).collect::<String>());
    t += &format!(
        "<w:tr><w:trPr><w:tblHeader/></w:trPr>{}</w:tr>",
        head.iter()
            .enumerate()
            .map(|(i, h)| cell(w[i], h, true))
            .collect::<String>()
    );
    for r in rows {
        t += &format!(
            "<w:tr>{}</w:tr>",
            r.iter()
                .enumerate()
                .map(|(i, c)| cell(w[i], c, false))
                .collect::<String>()
        );
    }
    t + "</w:tbl>"
}
const MARKED_TIMES: &str = "The time zone of marked times was not confirmed, so they may be several hours off and out of order.";

/// The timeline. `marks` says, by entry, why its time cannot be called UTC.
fn timeline_table(c: &Case, marks: &TimeMarks) -> String {
    let marked = c.timeline.iter().any(|e| marks.contains_key(&e.id));
    let time = |e: &crate::Tl| match marks.get(&e.id) {
        Some(mark) => format!("{}\n{mark}", fmt_ts(e.ts)),
        None => fmt_ts(e.ts),
    };
    let mut tl: Vec<_> = c.timeline.iter().collect();
    tl.sort_by_key(|e| e.ts.unwrap_or(i64::MAX));
    let table = table(
        &[1300, 1700, 1450, 1950, 1800, 1160],
        &[
            if marked {
                "Time (UTC unless marked)"
            } else {
                "Time (UTC)"
            },
            "Event",
            "IP address",
            "Details",
            "Investigator notes",
            "Source",
        ],
        tl.iter()
            .map(|e| {
                vec![
                    time(e),
                    e.title.clone(),
                    e.ip.clone(),
                    e.detail.clone(),
                    e.note.clone(),
                    e.source.clone(),
                ]
            })
            .collect(),
    );
    if marked {
        table + &empty_content(MARKED_TIMES)
    } else {
        table
    }
}

fn evidence_table(c: &Case, dir: &Path) -> String {
    table(
        &[2600, 3900, 1100, 1760],
        &["File", "SHA-256", "Size", "Added (UTC)"],
        c.evidence
            .iter()
            .filter(|e| !e.skip)
            .map(|e| {
                vec![
                    e.name.clone(),
                    match integrity::check(dir, e) {
                        Integrity::Changed => format!(
                            "{}\nWARNING: the stored file no longer matches this hash.",
                            e.sha256
                        ),
                        Integrity::Missing => {
                            format!("{}\nWARNING: the stored file is missing.", e.sha256)
                        }
                        Integrity::Unchanged | Integrity::Unverified => e.sha256.clone(),
                    },
                    format!("{} B", e.size),
                    fmt_ts(Some(e.added)),
                ]
            })
            .collect(),
    )
}

struct Img {
    number: usize,
    rid: String,
    media: String,
    bytes: Vec<u8>,
    cx: i64,
    cy: i64,
    ext: &'static str,
    ctype: &'static str,
    caption: String,
    graph_capture: bool,
}
fn evidence_caption(e: &crate::Evidence, number: usize) -> String {
    let title = if e.title.trim().is_empty() {
        e.name.trim()
    } else {
        e.title.trim()
    };
    format!(
        "Figure {number}: {title}{}",
        if e.note.trim().is_empty() {
            String::new()
        } else {
            format!(" \u{2013} {}", e.note.trim())
        }
    )
}
fn load_images(c: &Case, dir: &Path) -> Vec<Img> {
    let mut v = vec![];
    for e in c.evidence.iter().filter(|e| !e.skip) {
        let lower = e.name.to_lowercase();
        let (ext, ctype) = if lower.ends_with(".png") {
            ("png", "image/png")
        } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
            ("jpg", "image/jpeg")
        } else if lower.ends_with(".gif") {
            ("gif", "image/gif")
        } else {
            continue;
        };
        let Ok(bytes) = std::fs::read(dir.join(&e.id)) else {
            continue;
        };
        // A changed image must not appear as the original. The evidence table carries the warning.
        if !integrity::matches_recorded_hash(e, &bytes) {
            continue;
        }
        let Ok(sz) = imagesize::blob_size(&bytes) else {
            continue;
        };
        let (w, h) = (
            sz.width.max(1) as f64 * 9525.0,
            sz.height.max(1) as f64 * 9525.0,
        );
        let s = (5_486_400.0 / w).min(6_400_800.0 / h).min(1.0); // max 6in wide, 7in tall
        let n = v.len() + 1;
        let caption = evidence_caption(e, n);
        v.push(Img {
            number: n,
            rid: format!("rIdLL{n}"),
            media: format!("ll_evidence_{n}.{ext}"),
            bytes,
            cx: (w * s) as i64,
            cy: (h * s) as i64,
            ext,
            ctype,
            caption,
            graph_capture: lower.starts_with("loglens-graph-"),
        });
    }
    v
}
fn pic_para(i: &Img, n: usize) -> String {
    format!("<w:p><w:pPr><w:keepNext/></w:pPr>{}</w:p><w:p><w:r><w:drawing><wp:inline xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\" distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\"><wp:extent cx=\"{cx}\" cy=\"{cy}\"/><wp:docPr id=\"{id}\" name=\"Evidence image {n}\" descr=\"{alt}\"/><wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" noChangeAspect=\"1\"/></wp:cNvGraphicFramePr><a:graphic xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:pic xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:nvPicPr><pic:cNvPr id=\"{id}\" name=\"image{n}\"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" r:embed=\"{rid}\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"{cx}\" cy=\"{cy}\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>",
        run(&i.caption, true, false, 20), cx = i.cx, cy = i.cy, id = 1000 + n, n = n, rid = i.rid, alt = esc(&i.caption).replace('"', "'"))
}

fn phishing_summary(c: &Case) -> String {
    let mut summary = String::new();
    summary += &fill(
        c,
        "On {rep_date}, {rep_name} at {rep_org} reported suspicious email activity involving {comp_user}.",
    );
    summary += &fill(
        c,
        "Reported email subjects: {phish_title}. Reported senders: {phish_sender}. Originating organizations: {origin_org}.",
    );
    summary += &fill(
        c,
        "Investigation findings: {findings}. Response actions and remediation are documented below; this summary does not presume user interaction or account compromise.",
    );
    summary += &fill(
        c,
        "Current outcome: {outcome}. Continued monitoring is recommended where appropriate.",
    );
    summary
}

pub fn build(
    c: &Case,
    template: &[u8],
    ev_dir: &Path,
    marks: &TimeMarks,
) -> Result<Vec<u8>, String> {
    let mut zin = ZipArchive::new(Cursor::new(template)).map_err(|e| format!("template: {e}"))?;
    let mut xml = String::new();
    zin.by_name("word/document.xml")
        .map_err(|e| e.to_string())?
        .read_to_string(&mut xml)
        .map_err(|e| e.to_string())?;
    let b0 = xml.find("<w:body>").ok_or("template has no body")? + "<w:body>".len();
    let sect = &xml[xml.rfind("<w:sectPr").ok_or("template has no sectPr")?
        ..xml.rfind("</w:body>").ok_or("bad template")?];

    let mut b = report_title(if c.title.trim().is_empty() {
        "Untitled report"
    } else {
        c.title.trim()
    });
    let category = if c.category_label.trim().is_empty() {
        "Incident response"
    } else {
        c.category_label.trim()
    };
    b += &format!(
        "<w:p><w:pPr><w:spacing w:after=\"180\"/></w:pPr>{}</w:p>",
        run_color(category, false, "666666", 18)
    );
    b += &metadata_table(c);
    let phish = c.category.is_empty() || c.category == "phishing";
    b += &heading("Executive summary");
    if phish {
        b += &phishing_summary(c);
    } else {
        b += &fill(c, "Detected or reported on {rep_date} by {rep_name}.");
        b += &fill(c, "{summary}");
        b += &fill(c, "Impact: {impact}.");
        b += &fill(c, "As of this report: {outcome}.");
        let rows: Vec<String> = c
            .intake
            .iter()
            .filter(|i| !field(c, &i.key).is_empty())
            .map(|i| {
                bullet(
                    3,
                    0,
                    &(run(&format!("{}: ", i.label), true, false, 20)
                        + &run(field(c, &i.key), false, false, 20)),
                )
            })
            .collect();
        if !rows.is_empty() {
            b += &rows.concat();
        }
    }

    b += &heading("Response narrative");
    for (key, label) in [
        ("detection", "Detection"),
        ("analysis", "Analysis"),
        ("attack_vector", "Attack vector / root cause"),
        ("containment", "Containment"),
        ("eradication", "Eradication"),
        ("recovery", "Recovery"),
        ("post", "Post-incident / recommendations"),
        ("operations", "Operations conducted"),
    ] {
        b += &phase_heading(label);
        b += &bullets(c, key, 3);
    }

    b += &heading("Technical analysis");
    let indicators: Vec<_> = c
        .iocs
        .iter()
        .filter(|ioc| !ioc.value.trim().is_empty())
        .map(|ioc| {
            let value = if matches!(ioc.kind.as_str(), "domain" | "url") {
                defang(ioc.value.trim())
            } else {
                ioc.value.trim().to_string()
            };
            let mut text = format!("{}: {value}", ioc.kind.to_uppercase());
            let note = ioc.note.trim();
            if !note.is_empty() {
                text += " - ";
                text += note;
            }
            bullet(4, 0, &run(&text, false, false, 20))
        })
        .collect();
    if indicators.is_empty() {
        b += &empty_content("No indicators recorded.");
    } else {
        b += &indicators.concat();
    }

    b += &heading("Timeline of events");
    if c.timeline.is_empty() {
        b += &empty_content("No timeline entries.");
    } else {
        b += &timeline_table(c, marks);
    }

    let imgs = load_images(c, ev_dir);
    let evidence_imgs: Vec<&Img> = imgs.iter().filter(|image| !image.graph_capture).collect();
    let graph_imgs: Vec<&Img> = imgs.iter().filter(|image| image.graph_capture).collect();
    b += &heading("Evidence collected");
    if c.evidence.iter().any(|e| !e.skip) {
        b += &evidence_table(c, ev_dir);
    } else {
        b += &empty_content("No evidence marked for inclusion.");
    }
    if !evidence_imgs.is_empty() {
        b += &heading("Evidence images");
        for i in &evidence_imgs {
            b += &pic_para(i, i.number);
        }
    }
    let done: Vec<_> = c.checklist.iter().filter(|k| k.done).collect();
    b += &heading("Response actions performed");
    if !done.is_empty() {
        for k in done {
            b += &bullet(6, k.level.min(1), &run(&k.text, k.bold, false, 20));
        }
    } else {
        b += &empty_content("No completed checklist actions.");
    }
    if !graph_imgs.is_empty() {
        b += &heading("Graph captures");
        for i in &graph_imgs {
            b += &pic_para(i, i.number);
        }
    }
    let doc = format!("{}{}{}</w:body></w:document>", &xml[..b0], b, sect);

    let mut out = Cursor::new(Vec::new());
    let mut zw = ZipWriter::new(&mut out);
    for i in 0..zin.len() {
        let f = zin.by_index(i).map_err(|e| e.to_string())?;
        if f.name() == "word/_rels/document.xml.rels" && !imgs.is_empty() {
            let mut f = f;
            let mut s = String::new();
            f.read_to_string(&mut s).map_err(|e| e.to_string())?;
            let add: String = imgs.iter().map(|i| format!("<Relationship Id=\"{}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/{}\"/>", i.rid, i.media)).collect();
            let s = s.replace("</Relationships>", &format!("{add}</Relationships>"));
            zw.start_file("word/_rels/document.xml.rels", SimpleFileOptions::default())
                .map_err(|e| e.to_string())?;
            zw.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
        } else if f.name() == "[Content_Types].xml" && !imgs.is_empty() {
            let mut f = f;
            let mut s = String::new();
            f.read_to_string(&mut s).map_err(|e| e.to_string())?;
            for i in &imgs {
                if !s
                    .to_lowercase()
                    .contains(&format!("extension=\"{}\"", i.ext))
                {
                    if let Some(p) = s
                        .find("<Types")
                        .and_then(|p| s[p..].find('>').map(|q| p + q + 1))
                    {
                        s.insert_str(
                            p,
                            &format!(
                                "<Default Extension=\"{}\" ContentType=\"{}\"/>",
                                i.ext, i.ctype
                            ),
                        );
                    }
                }
            }
            zw.start_file("[Content_Types].xml", SimpleFileOptions::default())
                .map_err(|e| e.to_string())?;
            zw.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
        } else if f.name() == "word/document.xml" {
            zw.start_file("word/document.xml", SimpleFileOptions::default())
                .map_err(|e| e.to_string())?;
            zw.write_all(doc.as_bytes()).map_err(|e| e.to_string())?;
        } else {
            zw.raw_copy_file(f).map_err(|e| e.to_string())?;
        }
    }
    for i in &imgs {
        zw.start_file(
            format!("word/media/{}", i.media),
            SimpleFileOptions::default(),
        )
        .map_err(|e| e.to_string())?;
        zw.write_all(&i.bytes).map_err(|e| e.to_string())?;
    }
    zw.finish().map_err(|e| e.to_string())?;
    Ok(out.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn image_figure_title_falls_back_to_uploaded_filename() {
        let evidence = crate::Evidence {
            name: "screenshot-2026-12-01.png".into(),
            note: "Captured from the affected account".into(),
            ..crate::Evidence::default()
        };
        assert_eq!(
            evidence_caption(&evidence, 1),
            "Figure 1: screenshot-2026-12-01.png \u{2013} Captured from the affected account"
        );

        let titled = crate::Evidence {
            title: "Suspicious sign-in prompt".into(),
            ..evidence
        };
        assert_eq!(
            evidence_caption(&titled, 1),
            "Figure 1: Suspicious sign-in prompt \u{2013} Captured from the affected account"
        );
    }

    #[test]
    fn manual_response_writeup_reads_existing_fields() {
        let mut c = Case::default();
        c.fields
            .insert("detection".into(), "Alert received\nTicket reviewed".into());

        assert_eq!(
            lines(&c, "detection"),
            vec!["Alert received", "Ticket reviewed"]
        );
    }

    #[test]
    fn older_cases_default_to_manual_response_mode() {
        let c: Case = serde_json::from_str(r#"{"fields":{"detection":"Alert received"}}"#)
            .expect("legacy case should deserialize");

        assert_eq!(c.response_mode, "manual");
        assert_eq!(lines(&c, "detection"), vec!["Alert received"]);
    }

    #[test]
    fn assisted_response_writeup_reads_selected_attributes() {
        let mut c = Case {
            response_mode: "assisted".into(),
            ..Case::default()
        };
        c.fields
            .insert("detection".into(), "Outdated manual text".into());
        c.response_attributes.insert(
            "detection".into(),
            vec![
                "Alert received".into(),
                "  ".into(),
                "Ticket reviewed".into(),
            ],
        );

        assert_eq!(
            lines(&c, "detection"),
            vec!["Alert received", "Ticket reviewed"]
        );
    }

    #[test]
    fn copilot_response_uses_imported_attributes() {
        let mut c = Case {
            response_mode: "copilot".into(),
            ..Case::default()
        };
        c.response_attributes
            .insert("analysis".into(), vec!["Reviewed Workspace logs".into()]);

        assert_eq!(lines(&c, "analysis"), vec!["Reviewed Workspace logs"]);
    }

    #[test]
    fn response_phase_headings_use_compact_bold_hierarchy() {
        let heading = phase_heading("Detection:");

        assert!(heading.contains("<w:b/>"));
        assert!(heading.contains("<w:sz w:val=\"20\"/>"));
    }

    #[test]
    fn phishing_summary_accepts_multiple_accounts_and_messages_without_assumptions() {
        let mut c = Case::default();
        c.fields.insert(
            "comp_user".into(),
            "user-a@example.org; user-b@example.org".into(),
        );
        c.fields.insert(
            "phish_title".into(),
            "Invoice update; Shared document".into(),
        );
        c.fields.insert(
            "phish_sender".into(),
            "sender-a@example.net; sender-b@example.net".into(),
        );

        let summary = phishing_summary(&c);

        assert!(summary.contains("user-a@example.org; user-b@example.org"));
        assert!(summary.contains("Invoice update; Shared document"));
        assert!(summary.contains("sender-a@example.net; sender-b@example.net"));
        assert!(summary.contains("does not presume user interaction or account compromise"));
        assert!(!summary.contains("the recipient clicked"));
        assert!(!summary.contains("The account was later confirmed compromised"));
    }

    #[test]
    fn phishing_summary_formats_multiline_entities_and_ignores_removed_fields() {
        let mut c = Case::default();
        c.fields.insert(
            "comp_user".into(),
            "user-a@example.org\nuser-b@example.org".into(),
        );
        c.fields.insert(
            "controls".into(),
            "Reviewed sign-in logs\nChecked mailbox rules".into(),
        );
        c.fields.insert("recs".into(), "Review MFA policies".into());

        let summary = phishing_summary(&c);

        assert!(summary.contains("user-a@example.org; user-b@example.org"));
        assert!(!summary.contains("Reviewed sign-in logs"));
        assert!(!summary.contains("Review MFA policies"));
    }

    #[test]
    fn unconfirmed_times_are_marked_in_the_timeline() {
        let entry = |id: &str| crate::Tl {
            id: id.into(),
            ts: Some(1_791_540_192_000),
            ..crate::Tl::default()
        };
        let c = Case {
            timeline: vec![entry("known"), entry("unknown")],
            ..Case::default()
        };
        let marks = TimeMarks::from([("unknown".to_string(), "time zone unknown")]);
        let table = timeline_table(&c, &marks);
        assert_eq!(table.matches("time zone unknown").count(), 1);
        assert!(table.contains("Time (UTC unless marked)"));
        assert!(table.contains(MARKED_TIMES));
        let plain = timeline_table(&c, &TimeMarks::new());
        assert!(plain.contains("Time (UTC)") && !plain.contains(MARKED_TIMES));
    }

    #[test]
    fn timeline_report_includes_ip_and_investigator_notes() {
        let c = Case {
            timeline: vec![crate::Tl {
                id: "event-1".into(),
                ts: Some(1_796_136_000_000),
                title: "First suspicious sign-in".into(),
                ip: "203.0.113.7".into(),
                detail: "Successful sign-in from an unfamiliar location".into(),
                note: "First instance of the malicious IP".into(),
                source: "Identity logs".into(),
                ev: None,
                ..Default::default()
            }],
            ..Case::default()
        };
        let table = timeline_table(&c, &TimeMarks::new());

        assert!(table.contains("203.0.113.7"));
        assert!(table.contains("First instance of the malicious IP"));
        assert!(table.contains("Investigator notes"));
    }

    #[test]
    fn full_report_shows_indicator_notes_only_where_there_are_some() {
        let document = |note: &str| {
            let mut case = Case::default();
            case.iocs.push(crate::Ioc {
                kind: "ip".into(),
                value: "198.51.100.27".into(),
                note: note.into(),
                ..Default::default()
            });
            let template = include_bytes!("../assets/ir_template.docx");
            let output = build(&case, template, Path::new("missing"), &TimeMarks::new()).unwrap();
            let mut archive = zip::ZipArchive::new(Cursor::new(output)).unwrap();
            let mut xml = String::new();
            archive
                .by_name("word/document.xml")
                .unwrap()
                .read_to_string(&mut xml)
                .unwrap();
            xml
        };
        assert!(document("Made-up <note>\u{b}\nsecond line").contains(
            "IP: 198.51.100.27 - Made-up &lt;note&gt;</w:t><w:br/><w:t xml:space=\"preserve\">second line</w:t>"
        ));
        assert!(document("").contains(">IP: 198.51.100.27</w:t>"));
        assert_eq!(document(""), document(" \n "));
    }

    #[test]
    fn run_text_drops_invalid_characters_and_keeps_line_breaks() {
        let xml = run("a\u{0}\u{b}<b>\r\nsecond\nthird\u{FFFF}", false, false, 20);
        assert!(
            xml.contains("a&lt;b&gt;</w:t><w:br/><w:t xml:space=\"preserve\">second</w:t><w:br/>")
        );
        assert!(xml.contains(">third</w:t>"));
        assert_eq!(esc("one\u{1b}\ntwo"), "one\ntwo");
    }

    #[test]
    fn report_export_keeps_template_headers_and_renders_title_timeline_and_figures() {
        let evidence_dir = std::env::temp_dir().join(format!(
            "loglens-report-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock should be after Unix epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&evidence_dir).expect("evidence directory should be created");
        let image = include_bytes!("../assets/loglens-demo.png");
        let image_hash = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(image));
        std::fs::write(evidence_dir.join("image-1"), image)
            .expect("test evidence image should be written");
        let mut case = Case {
            title: "Incident & Response".into(),
            category_label: "Other security incident".into(),
            timeline: vec![crate::Tl {
                id: "event-1".into(),
                ts: Some(1_796_136_000_000),
                title: "First suspicious sign-in".into(),
                ip: "203.0.113.7".into(),
                detail: "Successful sign-in from an unfamiliar location".into(),
                note: "First instance of the malicious IP".into(),
                source: "Identity logs".into(),
                ev: None,
                ..Default::default()
            }],
            evidence: vec![crate::Evidence {
                id: "image-1".into(),
                name: "screenshot.png".into(),
                title: "Suspicious sign-in prompt".into(),
                note: "Captured from the affected account".into(),
                sha256: image_hash.clone(),
                size: image.len() as u64,
                added: 1_796_136_000_000,
                ..Default::default()
            }],
            ..Case::default()
        };
        case.fields
            .insert("district".into(), "Example Organization".into());
        case.fields.insert("snow".into(), "TICKET-1001".into());
        case.fields.insert("status".into(), "Open".into());
        case.iocs.push(crate::Ioc {
            kind: "ip".into(),
            value: "203.0.113.7".into(),
            ..Default::default()
        });
        let template = include_bytes!("../assets/ir_template.docx");
        let output = build(&case, template, &evidence_dir, &TimeMarks::new())
            .expect("report should be generated");
        let mut generated =
            ZipArchive::new(Cursor::new(output)).expect("generated report should be a DOCX");
        let mut document = String::new();
        generated
            .by_name("word/document.xml")
            .expect("report should contain its document body")
            .read_to_string(&mut document)
            .expect("document body should be readable");
        assert!(document.contains("Incident &amp; Response"));
        assert!(document.contains("Other security incident"));
        assert!(document.contains("CUSTOMER / ORGANIZATION"));
        assert!(document.contains("Example Organization"));
        assert!(document.contains("Executive summary"));
        assert!(document.contains("Response narrative"));
        assert!(document.contains("Technical analysis"));
        assert!(document.contains("Timeline of events"));
        assert!(document.contains("First suspicious sign-in"));
        assert!(document.contains("Investigator notes"));
        assert!(document.contains("IP: 203.0.113.7"));
        assert!(document.contains("No response details entered."));
        assert!(document.contains("No completed checklist actions."));
        assert!(!document.contains("[to be completed]"));
        assert!(document.contains("Figure 1: Suspicious sign-in prompt"));
        assert!(document.contains("r:embed=\"rIdLL1\""));
        assert!(document.contains("<w:headerReference"));
        assert!(generated
            .file_names()
            .any(|name| name == "word/media/ll_evidence_1.png"));

        let mut original =
            ZipArchive::new(Cursor::new(template)).expect("template should be a DOCX");
        for index in 0..original.len() {
            let mut original_file = original
                .by_index(index)
                .expect("template entry should open");
            let name = original_file.name().to_string();
            if !name.starts_with("word/header") || !name.ends_with(".xml") {
                continue;
            }
            let mut original_contents = Vec::new();
            original_file
                .read_to_end(&mut original_contents)
                .expect("template header should be readable");
            let mut generated_contents = Vec::new();
            generated
                .by_name(&name)
                .expect("report should preserve each template header")
                .read_to_end(&mut generated_contents)
                .expect("generated header should be readable");
            assert_eq!(generated_contents, original_contents, "header part {name}");
        }
        std::fs::write(evidence_dir.join("image-1"), b"tampered").unwrap();
        assert!(load_images(&case, &evidence_dir).is_empty());
        let changed = evidence_table(&case, &evidence_dir);
        assert!(changed.contains(&image_hash) && changed.contains("no longer matches this hash"));

        std::fs::remove_dir_all(&evidence_dir).expect("test evidence should be cleaned up");
    }

    #[test]
    fn legacy_timeline_entries_default_ip_and_notes() {
        let c: Case = serde_json::from_str(
            r#"{"timeline":[{"id":"old","title":"Old event","source":"manual"}]}"#,
        )
        .expect("legacy timeline entry should deserialize");

        assert_eq!(c.timeline[0].ip, "");
        assert_eq!(c.timeline[0].note, "");
    }
}
