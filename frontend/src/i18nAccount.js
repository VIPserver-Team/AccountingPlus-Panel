// My Account: the Admin changes the username and password of its own login. [English, فارسی] pairs, merged into the main tables by i18n.js.
// The panel calls the Owner "Admin" (Administrator) everywhere, so these sentences do too.
const D = {
  acct_nav: ["My account", "حساب من"], acct_title: ["My account", "حساب من"], acct_open: ["Open My account", "باز کردن حساب من"],
  acct_lead: ["Change the username and password you sign in with. Your permissions, your data and every other administrator stay exactly as they are.", "نام کاربری و گذرواژهٔ ورود خود را تغییر دهید. دسترسی‌ها، داده‌ها و سایر مدیران بدون تغییر می‌مانند."],
  acct_settingsLead: ["Change the username and password you sign in with. The current password is always asked for.", "نام کاربری و گذرواژهٔ ورود را تغییر دهید. گذرواژهٔ فعلی همیشه پرسیده می‌شود."],
  acct_signin: ["Sign-in details", "اطلاعات ورود"],
  acct_username: ["Username", "نام کاربری"], acct_usernameHint: ["Up to 64 characters, no spaces. Capital and small letters are different.", "حداکثر ۶۴ نویسه، بدون فاصله. حروف بزرگ و کوچک با هم فرق دارند."],
  acct_newPassword: ["New password", "گذرواژهٔ جدید"], acct_newPasswordHint: ["Leave empty to keep the current password. Any password of at least one character is accepted.", "برای نگه‌داشتن گذرواژهٔ فعلی خالی بگذارید. هر گذرواژه‌ای با دست‌کم یک نویسه پذیرفته می‌شود."],
  acct_repeat: ["Repeat the new password", "تکرار گذرواژهٔ جدید"],
  acct_current: ["Current password", "گذرواژهٔ فعلی"], acct_currentHint: ["Asked every time, even though you are signed in.", "هر بار پرسیده می‌شود، حتی با ورود فعال."],
  acct_show: ["Show passwords", "نمایش گذرواژه‌ها"], acct_save: ["Save changes", "ذخیرهٔ تغییرات"], acct_saving: ["Saving…", "در حال ذخیره…"],
  acct_after: ["After saving, every session of this account ends, including this one, and you sign in again with the new details. Other administrators stay signed in.", "پس از ذخیره، همهٔ نشست‌های این حساب، از جمله همین نشست، بسته می‌شود و با اطلاعات جدید دوباره وارد می‌شوید. سایر مدیران وارد می‌مانند."],
  acct_mismatch: ["The two new passwords are different.", "دو گذرواژهٔ جدید یکسان نیستند."],
  acct_nothing: ["Change the username or type a new password first.", "ابتدا نام کاربری را تغییر دهید یا گذرواژهٔ جدیدی بنویسید."],
  acct_ownerOnly: ["Only the main Administrator account can change its sign-in details here.", "فقط حساب اصلی Administrator می‌تواند اطلاعات ورود خود را اینجا تغییر دهد."],
  acct_doneUser: ["Your username is now {name}. Sign in with it and your existing password.", "نام کاربری شما اکنون {name} است. با آن و گذرواژهٔ قبلی وارد شوید."],
  acct_donePass: ["Your password was changed. Sign in with the new password.", "گذرواژهٔ شما تغییر کرد. با گذرواژهٔ جدید وارد شوید."],
  acct_doneBoth: ["Your username is now {name} and your password was changed. Sign in with both.", "نام کاربری شما اکنون {name} است و گذرواژه‌تان تغییر کرد. با هر دو وارد شوید."],

  e_current_password_wrong: ["The current password is not correct. Nothing was changed.", "گذرواژهٔ فعلی درست نیست. چیزی تغییر نکرد."],
  e_credential_form_locked: ["Too many wrong answers. This form is locked for 15 minutes; nothing was changed.", "پاسخ‌های نادرست زیاد بود. این فرم ۱۵ دقیقه قفل است؛ چیزی تغییر نکرد."],
  e_nothing_to_change: ["Nothing to change: the username and password are the same as they are now.", "چیزی برای تغییر نیست: نام کاربری و گذرواژه همان است که هست."],
  e_login_name_invalid: ["The username must be 1 to 64 characters with no spaces.", "نام کاربری باید ۱ تا ۶۴ نویسه و بدون فاصله باشد."],
  e_new_password_invalid: ["The new password needs at least one character (at most 1024).", "گذرواژهٔ جدید دست‌کم یک نویسه می‌خواهد (حداکثر ۱۰۲۴)."],
  e_owner_password_via_account: ["The Administrator's own password is changed in My account, which asks for the current password.", "گذرواژهٔ خود Administrator در «حساب من» تغییر می‌کند که گذرواژهٔ فعلی را می‌پرسد."],
  e_credential_self_check_failed: ["The new details could not be verified, so nothing was changed. Try again.", "اطلاعات جدید تأیید نشد، پس چیزی تغییر نکرد. دوباره تلاش کنید."],
}
export const account = { fa: {}, en: {} }
for (const [key, [en, fa]] of Object.entries(D)) {
  account.en[key] = en
  account.fa[key] = fa
}
