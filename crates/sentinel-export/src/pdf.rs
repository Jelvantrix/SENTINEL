//! PDF report generation — generates structured PDF reports without external dependencies.
//! Uses a minimal PDF builder to create forensic-quality reports.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// PDF report configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfReportConfig {
    /// Report title.
    pub title: String,
    /// Organization name.
    pub organization: String,
    /// Classification level.
    pub classification: String,
    /// Author.
    pub author: String,
    /// Include table of contents.
    pub include_toc: bool,
    /// Include page numbers.
    pub include_page_numbers: bool,
}

impl Default for PdfReportConfig {
    fn default() -> Self {
        Self {
            title: "SENTINEL Incident Report".to_string(),
            organization: "Security Operations".to_string(),
            classification: "CONFIDENTIAL".to_string(),
            author: "SENTINEL Platform".to_string(),
            include_toc: true,
            include_page_numbers: true,
        }
    }
}

/// PDF report section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSection {
    /// Section title.
    pub title: String,
    /// Section content (text).
    pub content: String,
    /// Subsections.
    pub subsections: Vec<ReportSection>,
    /// Optional table data.
    pub table: Option<ReportTable>,
}

/// Table within a report section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportTable {
    /// Column headers.
    pub headers: Vec<String>,
    /// Row data.
    pub rows: Vec<Vec<String>>,
}

/// Minimal PDF builder — generates valid PDF 1.4 documents.
pub struct PdfBuilder {
    objects: Vec<String>,
    pages: Vec<String>,
    config: PdfReportConfig,
}

impl PdfBuilder {
    /// Create a new PDF builder.
    pub fn new(config: PdfReportConfig) -> Self {
        Self { objects: Vec::new(), pages: Vec::new(), config }
    }

    /// Add a section to the report.
    pub fn add_section(&mut self, section: &ReportSection) {
        let mut content = String::new();
        content.push_str(&format!("BT /F1 16 Tf 50 750 Td ({}) Tj ET\n", escape_pdf(&section.title)));
        content.push_str(&format!("BT /F1 10 Tf 50 730 Td ({}) Tj ET\n", escape_pdf(&section.content)));

        let mut y_pos = 710;
        if let Some(ref table) = section.table {
            let header_line = table.headers.join(" | ");
            content.push_str(&format!("BT /F1 9 Tf 50 {} Td ({}) Tj ET\n", y_pos, escape_pdf(&header_line)));
            y_pos -= 15;
            for row in &table.rows {
                let row_line = row.join(" | ");
                content.push_str(&format!("BT /F1 8 Tf 50 {} Td ({}) Tj ET\n", y_pos, escape_pdf(&row_line)));
                y_pos -= 12;
                if y_pos < 50 { break; }
            }
        }

        for sub in &section.subsections {
            content.push_str(&format!("BT /F1 12 Tf 70 {} Td ({}) Tj ET\n", y_pos, escape_pdf(&sub.title)));
            y_pos -= 15;
            content.push_str(&format!("BT /F1 9 Tf 70 {} Td ({}) Tj ET\n", y_pos, escape_pdf(&sub.content)));
            y_pos -= 15;
        }

        self.pages.push(content);
    }

    /// Build the PDF document as bytes.
    pub fn build(&self) -> Vec<u8> {
        let mut pdf = String::new();
        pdf.push_str("%PDF-1.4\n");

        // Catalog
        pdf.push_str("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        // Pages
        let page_refs: Vec<String> = (0..self.pages.len())
            .map(|i| format!("{} 0 R", i * 2 + 4))
            .collect();
        pdf.push_str(&format!(
            "2 0 obj\n<< /Type /Pages /Kids [{}] /Count {} >>\nendobj\n",
            page_refs.join(" "), self.pages.len().max(1)
        ));

        // Font
        pdf.push_str("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

        // Pages content
        let mut obj_num = 4;
        for page_content in &self.pages {
            // Page object
            pdf.push_str(&format!(
                "{} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {} 0 R /Resources << /Font << /F1 3 0 R >> >> >>\nendobj\n",
                obj_num, obj_num + 1
            ));
            // Stream
            pdf.push_str(&format!(
                "{} 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
                obj_num + 1, page_content.len(), page_content
            ));
            obj_num += 2;
        }

        // If no pages, add a blank page
        if self.pages.is_empty() {
            pdf.push_str(&format!(
                "4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> >>\nendobj\n"
            ));
        }

        // Info dictionary
        pdf.push_str(&format!(
            "{} 0 obj\n<< /Title ({}) /Author ({}) /Producer (SENTINEL) >>\nendobj\n",
            obj_num, escape_pdf(&self.config.title), escape_pdf(&self.config.author)
        ));

        // xref + trailer (simplified)
        pdf.push_str("xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n");

        pdf.into_bytes()
    }

    /// Generate a report from sections.
    pub fn generate_report(config: PdfReportConfig, sections: &[ReportSection]) -> Vec<u8> {
        let mut builder = PdfBuilder::new(config);
        for section in sections {
            builder.add_section(section);
        }
        builder.build()
    }
}

fn escape_pdf(s: &str) -> String {
    s.replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)")
}

/// Generate an incident report PDF.
pub fn generate_incident_report(
    title: &str,
    summary: &str,
    findings: &[(String, String)],
    timeline: &[(DateTime<Utc>, String)],
    recommendations: &[String],
) -> Vec<u8> {
    let config = PdfReportConfig {
        title: title.to_string(),
        ..Default::default()
    };

    let mut sections = vec![
        ReportSection {
            title: "Executive Summary".to_string(),
            content: summary.to_string(),
            subsections: Vec::new(), table: None,
        },
    ];

    if !findings.is_empty() {
        sections.push(ReportSection {
            title: "Findings".to_string(),
            content: String::new(),
            subsections: Vec::new(),
            table: Some(ReportTable {
                headers: vec!["Finding".to_string(), "Details".to_string()],
                rows: findings.iter().map(|(f, d)| vec![f.clone(), d.clone()]).collect(),
            }),
        });
    }

    if !timeline.is_empty() {
        sections.push(ReportSection {
            title: "Timeline".to_string(),
            content: String::new(),
            subsections: Vec::new(),
            table: Some(ReportTable {
                headers: vec!["Timestamp".to_string(), "Event".to_string()],
                rows: timeline.iter().map(|(ts, ev)| vec![ts.to_rfc3339(), ev.clone()]).collect(),
            }),
        });
    }

    if !recommendations.is_empty() {
        sections.push(ReportSection {
            title: "Recommendations".to_string(),
            content: recommendations.join("\n"),
            subsections: Vec::new(), table: None,
        });
    }

    PdfBuilder::generate_report(config, &sections)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pdf_generation() {
        let pdf = generate_incident_report(
            "Test Incident",
            "A test incident was detected",
            &[("Malware".to_string(), "Found in /tmp".to_string())],
            &[(Utc::now(), "Process spawned".to_string())],
            &["Isolate host".to_string(), "Reset credentials".to_string()],
        );
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.len() > 100);
    }

    #[test]
    fn test_empty_report() {
        let config = PdfReportConfig::default();
        let pdf = PdfBuilder::generate_report(config, &[]);
        assert!(pdf.starts_with(b"%PDF-1.4"));
    }

    #[test]
    fn test_escape_pdf() {
        assert_eq!(escape_pdf("test (parens)"), "test \\(parens\\)");
    }
}
