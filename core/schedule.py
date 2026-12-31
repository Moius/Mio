"""Calendar boundaries in the supplied local timezone."""
from datetime import datetime, timedelta


def due(last, now, period):
    return last is None or now < last or now - last >= period


def weekly_slot(now, zone, weekday, at):
    if not 0 <= weekday <= 6 or at.tzinfo is not None:
        raise ValueError('invalid slot')
    local = datetime.fromtimestamp(now, zone)
    day = local.date() - timedelta(days=(local.weekday() - weekday) % 7)
    if day == local.date() and local.time() < at:
        day -= timedelta(days=7)
    return day
