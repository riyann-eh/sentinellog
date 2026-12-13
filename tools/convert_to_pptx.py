"""Convert Markdown presentation to PowerPoint"""
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
import re

def parse_markdown_slides(md_file):
    """Parse markdown file into slides"""
    with open(md_file, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Split by slide separators (---)
    slides_raw = content.split('\n---\n')
    
    slides = []
    for slide_raw in slides_raw:
        if not slide_raw.strip():
            continue
        
        lines = slide_raw.strip().split('\n')
        
        # Extract title (lines starting with #)
        title = ""
        subtitle = ""
        content_lines = []
        
        in_code_block = False
        code_block = []
        
        for line in lines:
            # Handle code blocks
            if line.strip().startswith('```'):
                if in_code_block:
                    # End of code block
                    content_lines.append(('code', '\n'.join(code_block)))
                    code_block = []
                    in_code_block = False
                else:
                    in_code_block = True
                continue
            
            if in_code_block:
                code_block.append(line)
                continue
            
            # Skip front matter
            if line.strip() == '---' or line.startswith('title:') or line.startswith('author:') or line.startswith('date:'):
                continue
            
            # Extract titles
            if line.startswith('# '):
                title = line[2:].strip()
            elif line.startswith('## '):
                if not title:
                    title = line[3:].strip()
                else:
                    subtitle = line[3:].strip()
            elif line.startswith('### '):
                content_lines.append(('heading', line[4:].strip()))
            elif line.strip().startswith('| '):
                # Table row
                content_lines.append(('table', line.strip()))
            elif line.strip().startswith('- ') or line.strip().startswith('* '):
                # Bullet point
                content_lines.append(('bullet', line.strip()[2:]))
            elif line.strip().startswith('✓ ') or line.strip().startswith('✅ '):
                content_lines.append(('bullet', line.strip()))
            elif line.strip().startswith('⚠️ ') or line.strip().startswith('⚠ '):
                content_lines.append(('bullet', line.strip()))
            elif line.strip().startswith('🔮 '):
                content_lines.append(('bullet', line.strip()))
            elif line.strip().startswith(('1.', '2.', '3.', '4.', '5.', '6.', '7.', '8.', '9.')):
                # Numbered list
                content_lines.append(('bullet', line.strip()))
            elif line.strip() and not line.startswith('#'):
                # Regular text
                content_lines.append(('text', line.strip()))
        
        if title or content_lines:
            slides.append({
                'title': title,
                'subtitle': subtitle,
                'content': content_lines
            })
    
    return slides

def create_presentation(slides, output_file):
    """Create PowerPoint presentation from slides"""
    prs = Presentation()
    prs.slide_width = Inches(10)
    prs.slide_height = Inches(7.5)
    
    for slide_data in slides:
        # Title slide layout (has title and subtitle)
        if slide_data['subtitle'] and not slide_data['content']:
            slide = prs.slides.add_slide(prs.slide_layouts[0])  # Title Slide
            title = slide.shapes.title
            subtitle = slide.placeholders[1]
            
            title.text = slide_data['title']
            subtitle.text = slide_data['subtitle']
        
        # Regular slide
        else:
            slide = prs.slides.add_slide(prs.slide_layouts[1])  # Title and Content
            
            # Set title
            if slide_data['title']:
                title = slide.shapes.title
                title.text = slide_data['title']
                if slide_data['subtitle']:
                    title.text += '\n' + slide_data['subtitle']
            
            # Add content
            if slide_data['content']:
                # Get the content placeholder
                body_shape = slide.shapes.placeholders[1]
                text_frame = body_shape.text_frame
                text_frame.clear()
                text_frame.word_wrap = True
                
                for i, (content_type, content_text) in enumerate(slide_data['content']):
                    if content_type == 'bullet':
                        p = text_frame.add_paragraph() if i > 0 else text_frame.paragraphs[0]
                        p.text = content_text.replace('**', '')
                        p.level = 0
                        p.font.size = Pt(16)
                    
                    elif content_type == 'text':
                        p = text_frame.add_paragraph() if i > 0 else text_frame.paragraphs[0]
                        p.text = content_text.replace('**', '')
                        p.font.size = Pt(18)
                    
                    elif content_type == 'heading':
                        p = text_frame.add_paragraph() if i > 0 else text_frame.paragraphs[0]
                        p.text = content_text.replace('**', '')
                        p.font.size = Pt(20)
                        p.font.bold = True
                    
                    elif content_type == 'code':
                        p = text_frame.add_paragraph() if i > 0 else text_frame.paragraphs[0]
                        p.text = content_text[:200]  # Limit code length
                        p.font.size = Pt(12)
                        p.font.name = 'Courier New'
                    
                    elif content_type == 'table':
                        # Simple table representation
                        p = text_frame.add_paragraph() if i > 0 else text_frame.paragraphs[0]
                        p.text = content_text.replace('|', ' | ')
                        p.font.size = Pt(14)
    
    prs.save(output_file)
    print(f"✓ PowerPoint created: {output_file}")

if __name__ == '__main__':
    import sys
    
    md_file = 'docs/PRESENTATION.md'
    output_file = 'docs/PRESENTATION.pptx'
    
    if len(sys.argv) > 1:
        md_file = sys.argv[1]
    if len(sys.argv) > 2:
        output_file = sys.argv[2]
    
    print(f"Converting {md_file} to PowerPoint...")
    slides = parse_markdown_slides(md_file)
    print(f"Found {len(slides)} slides")
    
    create_presentation(slides, output_file)
    print("Done!")
