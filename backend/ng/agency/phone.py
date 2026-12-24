"""Phone numbers: one canonical form (E.164) for storing and searching. Iranian numbers accept 09xx, 9xx, +989xx, 00989xx, Persian or Latin digits, spaces and dashes."""
import re

PERSIAN = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")


def normalize(raw, from_contact: bool = False) -> str:
    """The E.164 form, or ValueError('phone_invalid'). `from_contact`: Telegram sends a contact's number without '+', so it is read as an international number."""
    text = re.sub(r"[\s\-().]", "", str(raw or "").translate(PERSIAN))
    if text.startswith("00"):
        text = "+" + text[2:]
    elif from_contact and text[:1].isdigit():
        text = "+" + text
    if text.startswith("+"):
        digits = text[1:]
        if digits.startswith("980"):                 # "+98 0912...": the trunk zero typed by habit
            digits = "98" + digits[3:]
    elif re.fullmatch(r"09\d{9}", text):
        digits = "98" + text[1:]
    elif re.fullmatch(r"9\d{9}", text):
        digits = "98" + text
    else:
        raise ValueError("phone_invalid")
    if not re.fullmatch(r"[1-9]\d{7,14}", digits) or (digits.startswith("98") and not re.fullmatch(r"989\d{9}", digits)):
        raise ValueError("phone_invalid")                # Iran: mobile numbers only
    return "+" + digits
