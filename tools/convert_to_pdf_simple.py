"""Simple Markdown to PDF converter using reportlab"""
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, Preformatted
from reportlab.lib.enums import TA_JUSTIFY, TA_LEFT, TA_CENTER
from reportlab.lib import colors
import re

def parse_markdown_simple(md_file):
    """Parse markdown into reportlab elements"""
    with open(md_file, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Create custom styles
    styles = getSampleStyleSheet()
    
    # Custom styles
    styles.add(ParagraphStyle(
        name='CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#1a1a1a'),
        spaceAfter=30,
        alignment=TA_CENTER,
        fontName='Helvetica-Bold'
    ))
    
    styles.add(ParagraphStyle(
        name='CustomH1',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=colors.HexColor('#2563eb'),
        spaceAfter=12,
        spaceBefore=20,
        fontName='Helvetica-Bold'
    ))
    
    styles.add(ParagraphStyle(
        name='CustomH2',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.HexColor('#1e40af'),
        spaceAfter=10,
        spaceBefore=15,
        fontName='Helvetica-Bold'
    ))
    
    styles.add(ParagraphStyle(
        name='CustomH3',
        parent=styles['Heading3'],
        fontSize=12,
        textColor=colors.HexColor('#1e3a8a'),
        spaceAfter=8,
        spaceBefore=12,
        fontName='Helvetica-Bold'
    ))
    
    styles.add(ParagraphStyle(
        name='CustomBody',
        parent=styles['BodyText'],
        fontSize=11,
        leading=14,
        alignment=TA_JUSTIFY,
        spaceAfter=10
    ))
    
    styles.add(ParagraphStyle(
        name='CustomCode',
        parent=styles['Code'],
        fontSize=9,
        fontName='Courier',
        leftIndent=20,
        rightIndent=20,
        spaceAfter=10,
        spaceBefore=10,
        backColor=colors.HexColor('#f3f4f6')
    ))
    
    # Parse content
    lines = content.split('\n')
    elements = []
    
    in_code_block = False
    code_buffer = []
    in_table = False
    table_data = []
    
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        
        # Skip metadata at top
        if line.startswith('---') and i < 10:
            i += 1
            continue
        
        # Code blocks
        if line.startswith('```'):
            if in_code_block:
                # End code block
                code_text = '\n'.join(code_buffer)
                if len(code_text) > 2000:
                    code_text = code_text[:2000] + '\n... (truncated)'
                elements.append(Preformatted(code_text, styles['CustomCode']))
                elements.append(Spacer(1, 0.1*inch))
                code_buffer = []
                in_code_block = False
            else:
                in_code_block = True
            i += 1
            continue
        
        if in_code_block:
            code_buffer.append(line)
            i += 1
            continue
        
        # Tables
        if line.startswith('|'):
            if not in_table:
                in_table = True
                table_data = []
            
            # Parse table row
            cells = [cell.strip() for cell in line.split('|')[1:-1]]
            table_data.append(cells)
            i += 1
            
            # Check if next line is not a table
            if i >= len(lines) or not lines[i].strip().startswith('|'):
                # Create table
                if table_data:
                    # Filter out separator rows
                    table_data = [row for row in table_data if not all(
                        cell.replace('-', '').replace(' ', '') == '' for cell in row
                    )]
                    
                    if table_data:
                        t = Table(table_data, hAlign='LEFT')
                        t.setStyle(TableStyle([
                            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2563eb')),
                            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                            ('FONTSIZE', (0, 0), (-1, 0), 10),
                            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f9fafb')),
                            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                            ('FONTSIZE', (0, 1), (-1, -1), 9),
                        ]))
                        elements.append(t)
                        elements.append(Spacer(1, 0.2*inch))
                table_data = []
                in_table = False
            continue
        
        # Headings
        if line.startswith('# '):
            title = line[2:].strip()
            # Remove markdown links
            title = re.sub(r'\[([^\]]+)\]\([^\)]+\)', r'\1', title)
            elements.append(Paragraph(title, styles['CustomH1']))
            i += 1
            continue
        
        if line.startswith('## '):
            title = line[3:].strip()
            title = re.sub(r'\[([^\]]+)\]\([^\)]+\)', r'\1', title)
            elements.append(Paragraph(title, styles['CustomH2']))
            i += 1
            continue
        
        if line.startswith('### '):
            title = line[4:].strip()
            title = re.sub(r'\[([^\]]+)\]\([^\)]+\)', r'\1', title)
            elements.append(Paragraph(title, styles['CustomH3']))
            i += 1
            continue
        
        # Horizontal rules
        if line.startswith('---') and len(line) >= 3:
            elements.append(Spacer(1, 0.3*inch))
            i += 1
            continue
        
        # Regular paragraphs
        if line:
            # Clean up markdown
            text = line
            text = re.sub(r'\*\*([^\*]+)\*\*', r'<b>\1</b>', text)  # Bold
            text = re.sub(r'\*([^\*]+)\*', r'<i>\1</i>', text)  # Italic
            text = re.sub(r'`([^`]+)`', r'<font name="Courier">\1</font>', text)  # Code
            text = re.sub(r'\[([^\]]+)\]\([^\)]+\)', r'\1', text)  # Remove links but keep text
            
            # Bullet points
            if text.startswith('- ') or text.startswith('* '):
                text = '• ' + text[2:]
            
            try:
                elements.append(Paragraph(text, styles['CustomBody']))
            except Exception as e:
                # If paragraph fails, add as plain text
                print(f"Warning: Skipped problematic line: {text[:50]}...")
        else:
            elements.append(Spacer(1, 0.1*inch))
        
        i += 1
    
    return elements

def create_pdf(md_file, pdf_file):
    """Create PDF from markdown"""
    print(f"Converting {md_file} to PDF...")
    
    # Create PDF
    doc = SimpleDocTemplate(
        pdf_file,
        pagesize=letter,
        rightMargin=inch,
        leftMargin=inch,
        topMargin=inch,
        bottomMargin=inch
    )
    
    # Parse markdown
    elements = parse_markdown_simple(md_file)
    
    # Build PDF
    doc.build(elements)
    
    print(f"✓ PDF created: {pdf_file}")

if __name__ == '__main__':
    import sys
    
    md_file = 'docs/FINAL_REPORT_FOR_PROFESSOR.md'
    pdf_file = 'docs/FINAL_REPORT.pdf'
    
    if len(sys.argv) > 1:
        md_file = sys.argv[1]
    if len(sys.argv) > 2:
        pdf_file = sys.argv[2]
    
    try:
        create_pdf(md_file, pdf_file)
        print("Done!")
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
