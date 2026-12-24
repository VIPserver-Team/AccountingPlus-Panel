"""Secret-free exports of scoped receipts; no lookup of credential/secret tables."""
import io
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape


def render(batches,customers,format,locale='fa'):
    try:
        return xlsx(batches,customers,locale) if format=='xlsx' else pdf(batches,customers,locale)
    except ImportError as exc:
        # The export libraries are an optional extra (pyproject `exports`); a server without them answers clearly instead of failing with an internal error.
        raise ValueError('export_dependencies_missing') from exc


def xlsx(batches,customers,locale):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.table import Table, TableStyleInfo
    from openpyxl.utils import get_column_letter
    workbook=Workbook(); workbook.remove(workbook.active)
    headings=['Batch ID','Created (Asia/Tehran)','ISP','Group','Administrator','Type','Requested','Created','Failed','Status','Currency','Unit price','Total charged','Transactions','Comment']
    rows=[]
    for b in batches:
        money=b['financial'] or {}
        stamp=datetime.fromisoformat(b['display_time']).replace(tzinfo=None)
        rows.append([b['id'],stamp,b['isp'],b['group'],b['admin'],b['source'],b['requested_count'],b['created_count'],b['failed_count'],b['status'],
                     money.get('currency'),money.get('unit_amount'),money.get('total_charged'),', '.join(money.get('ledger_refs',[])),b['comment']])
    details=[[r['batch_id'],r['username'],r['customer_id'],r['result'],r['reason'],r['current_status']] for r in customers]
    for name,headers,values in [('Batches',headings,rows),('Customers',['Batch ID','Username','Customer ID','Result','Reason','Current status'],details)]:
        sheet=workbook.create_sheet(name)
        sheet.sheet_view.rightToLeft=locale=='fa'; sheet.sheet_view.showGridLines=False
        sheet.append(headers)
        for row in values: sheet.append(row)
        for cells in sheet.iter_rows():
            for cell in cells:
                # User-controlled strings must never become formulas or external references.
                if isinstance(cell.value,str): cell.data_type='s'
                cell.font=Font(name='Tahoma',size=11)
                cell.alignment=Alignment(horizontal='right' if locale=='fa' else 'left',vertical='center',wrap_text=True)
                if isinstance(cell.value,datetime): cell.number_format='yyyy-mm-dd hh:mm:ss'
                elif isinstance(cell.value,int): cell.number_format='#,##0'
        for cell in sheet[1]:
            cell.font=Font(name='Tahoma',size=11,bold=True,color='FFFFFF');cell.fill=PatternFill('solid',fgColor='183B56')
        sheet.row_dimensions[1].height=30
        for number in range(2,sheet.max_row+1): sheet.row_dimensions[number].height=32
        for index in range(1,len(headers)+1):
            sheet.column_dimensions[get_column_letter(index)].width=36 if index==1 or (name=='Customers' and index==3) else 24
        if values:
            table=Table(displayName=name+'Records',ref=f'A1:{get_column_letter(len(headers))}{sheet.max_row}')
            table.tableStyleInfo=TableStyleInfo(name='TableStyleMedium2',showRowStripes=True)
            sheet.add_table(table)
        sheet.auto_filter.ref=sheet.dimensions
        sheet.freeze_panes='B2'
        sheet.print_title_rows='1:1'; sheet.page_setup.orientation='landscape';sheet.sheet_properties.pageSetUpPr.fitToPage=True
        sheet.page_setup.fitToWidth=1; sheet.page_setup.fitToHeight=0
    output=io.BytesIO();workbook.save(output);return output.getvalue()


def pdf_kit(locale):
    """The shaped-Persian paragraph builder the PDF exports share: (font name, para(value, heading=False, width=720), rtl). Wrap logical words first, then shape/bidi each line."""
    from reportlab.lib.enums import TA_LEFT,TA_RIGHT
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph
    import arabic_reshaper
    from bidi.algorithm import get_display
    font='AccountingPlusVazirmatn'
    if font not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(font,str(Path(__file__).parent/'fonts/Vazirmatn-Regular.ttf')))
    rtl=locale=='fa'
    style=ParagraphStyle('body',fontName=font,fontSize=9,leading=16,alignment=TA_RIGHT if rtl else TA_LEFT,wordWrap='CJK')
    title=ParagraphStyle('title',parent=style,fontSize=17,leading=26,spaceAfter=12)
    def para(value,heading=False,width=720):
        text=str(value) if value is not None else '—'
        selected=title if heading else style
        if any('\u0600'<=ch<='\u06ff' for ch in text):
            # Wrap logical words first, then shape/bidi each line. Reversing an entire
            # multi-line paragraph before wrapping puts its last words on the first line.
            lines=[]
            for paragraph in text.splitlines():
                line=''
                for word in paragraph.split():
                    candidate=(line+' '+word).strip()
                    visual=get_display(arabic_reshaper.reshape(candidate))
                    if line and pdfmetrics.stringWidth(visual,font,selected.fontSize)>width:
                        lines.append(get_display(arabic_reshaper.reshape(line)));line=word
                    else:line=candidate
                lines.append(get_display(arabic_reshaper.reshape(line)))
            return Paragraph('<br/>'.join(escape(line) for line in lines),selected)
        return Paragraph('<br/>'.join(escape(line) for line in text.splitlines()) or '—',selected)
    return font,para,rtl


def pdf(batches,customers,locale):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4,landscape
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,LongTable,TableStyle,PageBreak,KeepTogether
    font,para,rtl=pdf_kit(locale)
    output=io.BytesIO()
    doc=SimpleDocTemplate(output,pagesize=landscape(A4),rightMargin=30,leftMargin=30,topMargin=30,bottomMargin=35)
    flow=[para('تاریخچه ساخت مشتریان' if rtl else 'Customer creation history',True),
          para('زمان‌ها: Asia/Tehran — اطلاعات ورود در این گزارش درج نمی‌شود.' if rtl else 'Times: Asia/Tehran. Credentials are excluded.'),Spacer(1,14)]
    for index,b in enumerate(batches):
        if index: flow.append(PageBreak())
        flow.extend([para(b['group']+' / '+b['isp'],True),para('Batch ID: '+b['id']),para(b['display_time']+' / '+b['admin']),
            para(f"Requested: {b['requested_count']}   Created: {b['created_count']}   Failed: {b['failed_count']}   Status: {b['status']}"),Spacer(1,8)])
        if b['financial']:
            f=b['financial'];flow.append(para(f"{f['currency'] or ''}   Unit price: {f['unit_amount'] if f['unit_amount'] is not None else 'unknown'}   Charged: {f['total_charged'] if f['total_charged'] is not None else 'unknown'}"))
        if b['comment']: flow.append(para(b['comment']))
        headers=['نام کاربری','نتیجه','وضعیت فعلی','علت'] if rtl else ['Username','Result','Current status','Reason']
        rows=[[para(x,width=162) for x in headers]]
        for r in customers:
            if r['batch_id']==b['id']: rows.append([para(r[k],width=162) for k in ('username','result','current_status','reason')])
        if len(rows)==1: rows.append([para('—') for _ in headers])
        if rtl: rows=[list(reversed(row)) for row in rows]
        table=LongTable(rows,colWidths=[180]*4,repeatRows=1,hAlign='RIGHT' if rtl else 'LEFT')
        table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#E8EFF5')),('LINEBELOW',(0,0),(-1,0),.8,colors.HexColor('#183B56')),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F5F8FB')]),('VALIGN',(0,0),(-1,-1),'TOP'),
            ('LEFTPADDING',(0,0),(-1,-1),9),('RIGHTPADDING',(0,0),(-1,-1),9),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6)]))
        flow.extend([Spacer(1,12),table])
    def footer(canvas,doc):
        canvas.saveState();canvas.setFont(font,8);canvas.drawString(30,20,'AccountingPlus');canvas.drawRightString(810,20,str(doc.page));canvas.restoreState()
    doc.build(flow,onFirstPage=footer,onLaterPages=footer)
    return output.getvalue()
