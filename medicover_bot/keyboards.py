from __future__ import annotations

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from aiogram.utils.keyboard import InlineKeyboardBuilder

from medicover_bot.models import AppointmentWatch, MedicoverUser


def main_menu_keyboard() -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    builder.button(text="💬 Internist Chat Toggle", callback_data="chat_menu")
    builder.button(text="👥 Users & Settings", callback_data="users")
    builder.button(text="➕ Add User", callback_data="add_user")
    builder.button(text="🔎 Check Now", callback_data="check_all")
    builder.button(text="📅 Appointments", callback_data="appts")
    builder.button(text="📊 Status", callback_data="status")
    builder.adjust(2, 2, 2)
    return builder.as_markup()


def chat_quick_toggle_keyboard(users: list[MedicoverUser]) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    for user in users:
        if user.chat_internist_enabled:
            text = f"⏹ Stop: {user.display_name}"
            target = 0
        else:
            text = f"▶️ Start: {user.display_name}"
            target = 1
        builder.button(text=text[:60], callback_data=f"chat_qtoggle:{user.id}:{target}")
    builder.button(text="🔎 Check All Now", callback_data="check_all")
    builder.button(text="🏠 Main Menu", callback_data="menu")
    builder.adjust(1)
    return builder.as_markup()


def users_list_keyboard(users: list[MedicoverUser]) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    for user in users:
        seek_badge = "🟢" if user.chat_internist_enabled else "⚪"
        auth_badge = "✅" if user.auth_status == "authenticated" else "🔐"
        builder.button(
            text=f"{seek_badge}{auth_badge} {user.display_name}"[:60],
            callback_data=f"user:{user.id}",
        )
    builder.button(text="➕ Add User", callback_data="add_user")
    builder.button(text="🏠 Main Menu", callback_data="menu")
    builder.adjust(1)
    return builder.as_markup()


def user_panel_keyboard(user: MedicoverUser) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    if user.chat_internist_enabled:
        builder.button(
            text="⏹ Stop seeking: Chat with Internist",
            callback_data=f"chat_toggle:{user.id}:0",
        )
    else:
        builder.button(
            text="▶️ Start seeking: Chat with Internist",
            callback_data=f"chat_toggle:{user.id}:1",
        )
    builder.button(text="🔍 Check Internist Chat Now", callback_data=f"user_check:{user.id}")
    builder.button(text="⚙️ Chat & User Settings", callback_data=f"user_settings:{user.id}")
    builder.button(text="📅 Appointment Watches", callback_data=f"user_watches:{user.id}")
    builder.button(text="🔐 Re-authenticate / 2FA", callback_data=f"user_reauth:{user.id}")
    builder.button(text="🗑 Delete User", callback_data=f"user_del_ask:{user.id}")
    builder.button(text="⬅️ Back to Users", callback_data="users")
    builder.button(text="🏠 Main Menu", callback_data="menu")
    builder.adjust(1, 1, 2, 2, 2)
    return builder.as_markup()


def user_settings_keyboard(user: MedicoverUser) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    always_icon = "✅" if user.always_notify_every_check else "❌"
    wh_icon = "✅" if user.working_hours_only else "❌"
    rep_icon = "✅" if user.repeat_while_open else "❌"
    cls_icon = "✅" if user.notify_on_close else "❌"
    interval_sec = user.chat_poll_interval_seconds
    interval_label = (
        f"{interval_sec}s ({interval_sec // 60}m)"
        if interval_sec % 60 == 0
        else f"{interval_sec}s"
    )
    jitter_sec = user.chat_poll_jitter_seconds
    if jitter_sec == 0:
        jitter_label = "+0s (fixed)"
    elif jitter_sec % 60 == 0:
        jitter_label = f"+0–{jitter_sec // 60}m"
    else:
        jitter_label = f"+0–{jitter_sec}s"
    builder.button(
        text=f"⏱ Poll Interval: {interval_label}",
        callback_data=f"uset_poll:{user.id}",
    )
    builder.button(
        text=f"🎲 Random Jitter: {jitter_label}",
        callback_data=f"uset_jitter:{user.id}",
    )
    builder.button(
        text=f"{always_icon} Notify on every check",
        callback_data=f"uset_always:{user.id}",
    )
    builder.button(
        text=f"{wh_icon} Working hours only (PL)",
        callback_data=f"uset_wh:{user.id}",
    )
    builder.button(
        text=f"🔕 Reminder Cooldown: {user.chat_notify_cooldown_minutes}m",
        callback_data=f"uset_cd:{user.id}",
    )
    builder.button(
        text=f"{rep_icon} Repeat alerts while open",
        callback_data=f"uset_rep:{user.id}",
    )
    builder.button(
        text=f"{cls_icon} Notify when chat closes",
        callback_data=f"uset_cls:{user.id}",
    )
    builder.button(
        text=f"🏷 Channel Keyword: {user.chat_channel_keyword}",
        callback_data=f"uset_kw:{user.id}",
    )
    builder.button(
        text=f"✏️ Rename Label: {user.label}",
        callback_data=f"uset_lbl:{user.id}",
    )
    builder.button(text="⬅️ Back to User", callback_data=f"user:{user.id}")
    builder.adjust(1)
    return builder.as_markup()


def confirm_delete_user_keyboard(user_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🗑 Confirm Delete", callback_data=f"user_del_yes:{user_id}"),
                InlineKeyboardButton(text="Cancel", callback_data=f"user:{user_id}"),
            ]
        ]
    )


def adduser_skip_label_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="Skip (use card number)", callback_data="adduser_skip_lbl")]
        ]
    )


def adduser_seek_choice_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="▶️ Yes, start seeking Internist chat now", callback_data="adduser_seek:1")],
            [InlineKeyboardButton(text="⏸ No, add paused", callback_data="adduser_seek:0")],
        ]
    )


def user_watches_keyboard(user_id: int, watches: list[AppointmentWatch]) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    for watch in watches:
        status_icon = "▶️" if watch.enabled else "⏸"
        next_state = 0 if watch.enabled else 1
        builder.button(
            text=f"{status_icon} {watch.name} ({watch.last_found_count})"[:42],
            callback_data=f"watch_toggle:{watch.id}:{next_state}",
        )
        builder.button(text="🗑", callback_data=f"watch_del:{watch.id}")
    builder.button(text="➕ Add Appointment Watch", callback_data=f"watch_add:{user_id}")
    builder.button(text="🔍 Check Watches Now", callback_data=f"watch_check_user:{user_id}")
    builder.button(text="⬅️ Back to User", callback_data=f"user:{user_id}")
    if watches:
        builder.adjust(*([2] * len(watches)), 1, 1, 1)
    else:
        builder.adjust(1)
    return builder.as_markup()


def appointments_overview_keyboard(users: list[MedicoverUser], watches: list[AppointmentWatch]) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    for watch in watches:
        icon = "▶️" if watch.enabled else "⏸"
        next_state = 0 if watch.enabled else 1
        builder.button(
            text=f"{icon} {watch.name}"[:42],
            callback_data=f"watch_toggle:{watch.id}:{next_state}",
        )
        builder.button(text="🗑", callback_data=f"watch_del:{watch.id}")
    for user in users:
        builder.button(
            text=f"➕ Add Watch for {user.display_name}"[:58],
            callback_data=f"watch_add:{user.id}",
        )
    builder.button(text="🏠 Main Menu", callback_data="menu")
    if watches:
        builder.adjust(*([2] * len(watches)), *([1] * (len(users) + 1)))
    else:
        builder.adjust(1)
    return builder.as_markup()


def paged_items_keyboard(
    items: list[dict],
    *,
    prefix: str,
    page: int,
    page_size: int = 16,
    extra_top_buttons: list[tuple[str, str]] | None = None,
    cancel_callback: str = "appts",
) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    if extra_top_buttons:
        for label, cb in extra_top_buttons:
            builder.button(text=label, callback_data=cb)

    total = len(items)
    start = max(0, page * page_size)
    end = min(total, start + page_size)
    for item in items[start:end]:
        item_id = str(item.get("id", ""))
        item_name = str(item.get("name") or item.get("value") or item_id)
        builder.button(text=item_name[:56], callback_data=f"{prefix}:{item_id}")

    nav_row: list[InlineKeyboardButton] = []
    if page > 0:
        nav_row.append(InlineKeyboardButton(text="⬅️ Prev", callback_data=f"{prefix}_pg:{page - 1}"))
    if end < total:
        nav_row.append(InlineKeyboardButton(text="Next ➡️", callback_data=f"{prefix}_pg:{page + 1}"))

    top_count = len(extra_top_buttons or [])
    shown_count = end - start
    builder.adjust(*([1] * (top_count + shown_count)))

    markup = builder.as_markup()
    if nav_row:
        markup.inline_keyboard.append(nav_row)
    markup.inline_keyboard.append([InlineKeyboardButton(text="❌ Cancel", callback_data=cancel_callback)])
    return markup


def watch_dates_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="📅 Next 14 days (default)", callback_data="w_dates_default")],
            [InlineKeyboardButton(text="❌ Cancel", callback_data="appts")],
        ]
    )
