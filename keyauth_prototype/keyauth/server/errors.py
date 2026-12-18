"""Исключения бизнес-логики сервера; API и панель отображают их в коды HTTP
с краткими сообщениями без внутренних подробностей."""


class ServerError(Exception):
    status = 400


class BadRequest(ServerError):
    """Некорректные данные запроса (422)."""
    status = 422


class Forbidden(ServerError):
    """Операция не разрешена (403)."""
    status = 403


class NotFound(ServerError):
    """Объект не найден (404)."""
    status = 404


class Conflict(ServerError):
    """Состояние не допускает операцию: устаревшая версия, нет шаблона входа (409)."""
    status = 409
