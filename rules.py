"""Луна · правила доступа.

Проверяются на сервере для каждого чтения и записи, поэтому их нельзя
обойти, подправив код страницы. Права в группах (кто пишет, кто удаляет,
кто меняет фото) проверяются для каждого участника отдельно.
"""
import storage

DEFP = {"send": True, "media": True, "poll": True, "add": True, "pin": False, "info": False}
ADMIN_RIGHTS = {"del", "pin", "info", "add"}
ADMIN_FIELDS = {"admins", "adm", "perms", "mp", "restr", "banned", "tags"}
LOCKED_FIELDS = {"owner", "type", "pub", "g"}


def owner_uid():
    m = storage.get("meta/owner")
    return m and m.get("uid")


def member(room, uid):
    return bool(room) and uid in (room.get("members") or [])


def is_admin(room, uid):
    return bool(room) and (room.get("owner") == uid or uid in (room.get("admins") or []))


def can(room, uid, right):
    if not room:
        return False
    if room.get("type") in ("dm", "saved"):
        return member(room, uid)
    if not member(room, uid):
        return False
    if room.get("owner") == uid:
        return True
    if uid in (room.get("admins") or []):
        if right in ("send", "media", "poll"):
            return True
        a = (room.get("adm") or {}).get(uid)
        return bool(a.get(right)) if isinstance(a, dict) else right in ADMIN_RIGHTS
    if room.get("type") == "channel":
        return False
    mp = (room.get("mp") or {}).get(uid)
    if isinstance(mp, dict) and right in mp and mp[right] is not None:
        return bool(mp[right])
    if (room.get("restr") or {}).get(uid) and right in ("send", "media", "poll"):
        return False
    return bool({**DEFP, **(room.get("perms") or {})}.get(right))


def split(path):
    return path.split("/")


# ---------------- чтение ----------------
def can_read(uid, path, data):
    p = split(path)
    top = p[0]
    if top in ("users", "names", "meta", "gifts", "sv"):
        return True
    if top == "priv":
        return len(p) == 2 and p[1] == uid
    if top == "grants":
        return data is None or data.get("to") == uid or owner_uid() == uid
    if top == "transfers":
        return data is None or uid in (data.get("to"), data.get("from"))
    if top == "stories":
        # история зашифрована; ключ лежит только у тех, кому её показали
        return data is None or data.get("by") == uid or uid in (data.get("keys") or {})
    if top == "rooms":
        room = storage.get("rooms/" + p[1]) if len(p) > 1 else None
        if len(p) == 2:
            d = data if data is not None else room
            return d is None or member(d, uid) or bool(d.get("pub"))
        return member(room, uid) or bool(room and room.get("pub") and len(p) <= 4)
    return False


# ---------------- запись ----------------
def can_write(uid, path, old, new, op):
    """op: set | update | delete. new — итоговый документ (после слияния)."""
    p = split(path)
    top = p[0]
    if top == "users":
        return len(p) == 2 and p[1] == uid and op != "delete"
    if top == "priv":
        return len(p) == 2 and p[1] == uid
    if top == "names":
        if op == "delete":
            return bool(old) and old.get("uid") == uid
        return (not old or old.get("uid") == uid) and new.get("uid") == uid
    if top == "meta":
        return len(p) == 2 and p[1] == "stock"
    if top == "grants":
        return op == "set" and not old and owner_uid() == uid
    if top == "transfers":
        return op == "set" and not old and new.get("from") == uid
    if top == "gifts":
        if not old:
            return new.get("from") == uid or new.get("by") == uid
        return op != "delete"
    if top == "stories":
        if not old:
            return op == "set" and new.get("by") == uid
        return old.get("by") == uid and (op == "delete" or new.get("by") == uid)
    if top == "sv":
        return True
    if top == "rooms":
        return room_write(uid, p, old, new, op)
    return False


def room_write(uid, p, old, new, op):
    rid = p[1]
    if len(p) == 2:
        if op == "delete":
            return bool(old) and old.get("owner") == uid
        if not old:  # создание
            mem = new.get("members") or []
            if uid not in mem:
                return False
            if rid.startswith("dm-"):
                return new.get("type") == "dm" and set(mem) <= set(rid[3:].split("-")) and len(mem) <= 2
            if rid.startswith("saved-"):
                return rid == "saved-" + uid and mem == [uid]
            return new.get("owner") == uid and new.get("type") in ("group", "channel")
        return room_update(uid, old, new)
    room = storage.get("rooms/" + rid)
    if not member(room, uid):
        return False
    if len(p) != 4 or p[2] != "msgs":
        return False
    if op == "delete":
        return bool(old) and (old.get("from") == uid or can(room, uid, "del"))
    if not old:
        if new.get("from") != uid:
            return False
        if new.get("svc"):
            return True
        if room.get("type") == "channel" and not is_admin(room, uid):
            return False
        if room.get("type") in ("group", "channel"):
            if not can(room, uid, "send"):
                return False
            if new.get("poll") and not can(room, uid, "poll"):
                return False
        return True
    # изменение: текст меняет только автор; остальные — только свои реакции и голоса
    diff = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
    if old.get("from") == uid and new.get("from") == uid:
        return True
    allowed = {"rxE", "votesE", "rx", "votes"}
    if not diff <= allowed:
        return False
    for f in ("rxE", "rx"):
        o, n = old.get(f) or {}, new.get(f) or {}
        if f == "rxE" and any(o.get(k) != n.get(k) for k in set(o) | set(n) if k != uid):
            return False
    for f in ("votesE", "votes"):
        o, n = old.get(f) or {}, new.get(f) or {}
        others = [k for k in set(o) | set(n) if o.get(k) != n.get(k) and k != uid]
        # в анонимных опросах голос лежит под случайным номером — разрешаем только новые номера
        if any(k in o and not k.startswith("a") for k in others):
            return False
    return True


def room_update(uid, old, new):
    if not member(old, uid):
        # вступить в открытый канал можно только самому, без других изменений
        if not old.get("pub") or uid in (old.get("banned") or []):
            return False
        diff = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
        return diff <= {"members"} and set(new.get("members") or []) - set(old.get("members") or []) == {uid}
    diff = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
    if diff & LOCKED_FIELDS and old.get("owner") != uid:
        return False
    if "owner" in diff:
        return False
    adm = is_admin(old, uid)
    if diff & ADMIN_FIELDS:
        if not adm:
            return False
        if ("adm" in diff or "admins" in diff) and old.get("owner") != uid and not can(old, uid, "addAdm"):
            # обычный админ может только снять себя
            if set(old.get("admins") or []) - set(new.get("admins") or []) != {uid}:
                return False
        if {"banned", "restr", "mp", "tags"} & diff and old.get("owner") != uid and not can(old, uid, "ban"):
            return False
        if "perms" in diff and old.get("owner") != uid and not can(old, uid, "ban"):
            return False
    if "members" in diff:
        before, after = set(old.get("members") or []), set(new.get("members") or [])
        added, removed = after - before, before - after
        if old.get("owner") in removed:
            return False
        if removed - {uid} and not (adm and can(old, uid, "ban")):
            return False
        if added and old.get("type") in ("group", "channel") and not can(old, uid, "add"):
            return False
        if added & set(old.get("banned") or []) and not adm:
            return False
    if {"title", "about", "photo"} & diff and not can(old, uid, "info"):
        return False
    if "info" in diff and not can(old, uid, "info") and new.get("kv") == old.get("kv"):
        return False
    if "pin" in diff and new.get("pin") is not None and not can(old, uid, "pin"):
        return False
    if "read" in diff:
        o, n = old.get("read") or {}, new.get("read") or {}
        if any(o.get(k) != n.get(k) for k in set(o) | set(n) if k != uid):
            return False
    return True
