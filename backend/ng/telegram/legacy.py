"""Pure keyboard helpers reused from legacy telegram/service.py and menu_config.py.
Source revision 3ed3f37; business handlers use the current Directory.
"""


def _reply_keyboard(rows):
    return {'keyboard': rows, 'resize_keyboard': True}

def _inline(rows):
    return {'inline_keyboard': rows}

def _nav_row(back):
    row = [{'text': '❌ لغو', 'callback_data': 'cnav:cancel'}]
    if back:
        row.insert(0, {'text': '⬅️ بازگشت', 'callback_data': 'cnav:back'})
    return row

def button_text(item):
    return (item['emoji'] + ' ' + item['label']).strip()

def render_rows(layout, allowed_actions):
    """Keyboard rows for Telegram: visible items the caller may see, with rows
    that end up empty dropped. allowed_actions is presentation-only."""
    rows = []
    for row in layout['rows']:
        out = [button_text(i) for i in row if i['visible'] and i['action_id'] in allowed_actions]
        if out:
            rows.append(out)
    return rows
