"""Справочники: возрастные группы, опыт, каналы связи, статусы заявок."""
AGE_GROUPS = {
    "u8": "6-8 лет", "u11": "9-11 лет", "u14": "12-14 лет", "u16": "15-16 лет",
}
EXPERIENCE = {
    "none": "Ещё не занимался", "yard": "Играет во дворе",
    "section": "Ходил в секцию", "team": "Играет за команду",
}
CHANNELS = {"call": "Звонок", "whatsapp": "WhatsApp", "telegram": "Telegram"}
STATUSES = {
    "new": "Новая", "called": "Связались", "invited": "Приглашён на отбор",
    "passed": "Прошёл отбор", "not_passed": "Развивающая группа", "cancelled": "Отменена",
}

# Права помощников в панели. Владелец (role=admin) может всё
PERMS = {
    "view_apps": "Смотреть заявки",
    "edit_apps": "Менять статус и заметки",
    "delete_apps": "Удалять заявки",
    "view_phones": "Видеть телефоны родителей",
    "export": "Скачивать заявки в Excel",
    "view_parents": "Смотреть список родителей",
    "view_stats": "Смотреть посещения сайта",
    "view_security": "Смотреть журнал безопасности",
}
# Готовые наборы, чтобы не ставить галочки вручную
PERM_PRESETS = {
    "Тренер": ["view_apps", "edit_apps", "view_phones"],
    "Менеджер": ["view_apps", "edit_apps", "view_phones", "export", "view_parents", "view_stats"],
    "Наблюдатель": ["view_apps", "view_stats"],
}
