"""Convert Markdown report to PDF"""
import markdown
from weasyprint import HTML, CSS
from weasyprint.text.fonts import FontConfiguration
import sys

def convert_markdown_to_pdf(md_file, pdf_file):
    """Convert markdown to PDF with styling"""
    
    # Read markdown file
    with open(md_file, 'r', encoding='utf-8') as f:
        md_content = f.read()
    
    # Convert markdown to HTML
    html_content = markdown.markdown(
        md_content,
        extensions=[
            'extra',
            'codehilite',
            'toc',
            'tables',
            'fenced_code'
        ]
    )
    
    # Add CSS styling
    css_style = """
    @page {
        size: letter;
        margin: 1in;
        @top-center {
            content: "SentinelLog - Security Log Analysis Project";
            font-size: 9pt;
            color: #666;
        }
        @bottom-right {
            content: counter(page);
            font-size: 9pt;
        }
    }
    
    body {
        font-family: 'Georgia', 'Times New Roman', serif;
        font-size: 11pt;
        line-height: 1.6;
        color: #333;
    }
    
    h1 {
        font-size: 24pt;
        color: #1a1a1a;
        margin-top: 24pt;
        margin-bottom: 12pt;
        border-bottom: 2px solid #2563eb;
        padding-bottom: 8pt;
        page-break-after: avoid;
    }
    
    h2 {
        font-size: 18pt;
        color: #2563eb;
        margin-top: 18pt;
        margin-bottom: 10pt;
        page-break-after: avoid;
    }
    
    h3 {
        font-size: 14pt;
        color: #1e40af;
        margin-top: 14pt;
        margin-bottom: 8pt;
        page-break-after: avoid;
    }
    
    h4 {
        font-size: 12pt;
        color: #1e3a8a;
        margin-top: 12pt;
        margin-bottom: 6pt;
        page-break-after: avoid;
    }
    
    p {
        margin-bottom: 10pt;
        text-align: justify;
    }
    
    code {
        font-family: 'Courier New', monospace;
        font-size: 9pt;
        background-color: #f3f4f6;
        padding: 2px 4px;
        border-radius: 3px;
    }
    
    pre {
        background-color: #f8f9fa;
        border: 1px solid #e5e7eb;
        border-radius: 4px;
        padding: 12pt;
        margin: 12pt 0;
        overflow-x: auto;
        page-break-inside: avoid;
    }
    
    pre code {
        background-color: transparent;
        padding: 0;
        font-size: 9pt;
        line-height: 1.4;
    }
    
    table {
        width: 100%;
        border-collapse: collapse;
        margin: 12pt 0;
        page-break-inside: avoid;
    }
    
    th {
        background-color: #2563eb;
        color: white;
        padding: 8pt;
        text-align: left;
        font-weight: bold;
        border: 1px solid #1e40af;
    }
    
    td {
        padding: 8pt;
        border: 1px solid #d1d5db;
    }
    
    tr:nth-child(even) {
        background-color: #f9fafb;
    }
    
    ul, ol {
        margin: 10pt 0;
        padding-left: 24pt;
    }
    
    li {
        margin-bottom: 6pt;
    }
    
    blockquote {
        border-left: 4px solid #2563eb;
        padding-left: 12pt;
        margin: 12pt 0;
        color: #4b5563;
        font-style: italic;
    }
    
    a {
        color: #2563eb;
        text-decoration: none;
    }
    
    a:hover {
        text-decoration: underline;
    }
    
    .toc {
        page-break-after: always;
    }
    
    hr {
        border: none;
        border-top: 1px solid #d1d5db;
        margin: 24pt 0;
    }
    """
    
    # Wrap HTML with full document structure
    full_html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>SentinelLog - Security Log Analysis Project</title>
    </head>
    <body>
        {html_content}
    </body>
    </html>
    """
    
    # Configure fonts
    font_config = FontConfiguration()
    
    # Create PDF
    print(f"Converting {md_file} to PDF...")
    HTML(string=full_html).write_pdf(
        pdf_file,
        stylesheets=[CSS(string=css_style, font_config=font_config)],
        font_config=font_config
    )
    
    print(f"✓ PDF created: {pdf_file}")

if __name__ == '__main__':
    md_file = 'docs/FINAL_REPORT_FOR_PROFESSOR.md'
    pdf_file = 'docs/FINAL_REPORT.pdf'
    
    if len(sys.argv) > 1:
        md_file = sys.argv[1]
    if len(sys.argv) > 2:
        pdf_file = sys.argv[2]
    
    try:
        convert_markdown_to_pdf(md_file, pdf_file)
        print("Done!")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
