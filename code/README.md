# Пять фрагментов кода

Исходники продукта закрыты. Здесь — пять мест, по которым видно, как написано
остальное. К каждому короткий разбор: какая проблема решается, что произошло бы
без защиты, на что смотреть в коде.

Порядок: безопасность входа → авторизация → механизм, который не даёт защите
протухнуть → конкурентный доступ → контракт ошибок.

---

## 1. Атаки на JWT: подделки собираются вручную

Полный файл — [`jwt_security_test.py`](jwt_security_test.py) (10 тестов).

Каждый тест **собирает поддельный токен руками** и убеждается, что он отклонён.
Если выпускать токены через дружелюбный API библиотеки, она сама заблокирует
атаку, и тест проверит библиотеку вместо нашего кода.

### Подмена алгоритма (algorithm confusion)

Сервис подписывает EdDSA, публичный ключ известен всем. Атакующий
берёт публичный ключ, объявляет `alg: HS256` и подписывает им токен как обычной
строкой-секретом. Наивная реализация видит «HS256», берёт «секрет» (тот же
публичный ключ) и подпись сходится — токен принят.

```python
def test_algorithm_confusion_hs256_rejected(...):
    header = _b64url({"alg": "HS256", "typ": "JWT"})
    payload = _b64url(_valid_payload(test_settings))
    signing_input = f"{header}.{payload}".encode()
    signature = hmac.new(
        test_settings.jwt.public_key.encode(),
        signing_input,
        hashlib.sha256,
    ).digest()
    forged = f"{header}.{payload}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"

    with pytest.raises(TokenInvalidError):
        token_service.decode(forged)
```

Защита — белый список алгоритмов, где только EdDSA. Заголовок токена на выбор
алгоритма не влияет.

### Рассинхрон часов: две границы вместо одной

```python
def test_iat_slightly_in_future_accepted(...):
    payload["iat"] = int(time.time()) + 5     # принимается: leeway 30 с

def test_iat_far_in_future_rejected(...):
    payload["iat"] = int(time.time()) + 120   # отвергается
```

Токен, выпущенный на пять секунд «в будущем», означает разъехавшиеся часы
между процессами. Без допуска пользователь получает случайные 401. Токен
на две минуты вперёд — уже попытка отодвинуть начало жизни токена, и допуск
такое не пропускает.

Два теста рядом фиксируют обе границы допуска. Уберут допуск — упадёт первый.
Расширят до бесконечности — упадёт второй.

Остальные векторы в файле: `alg:none`, подпись чужим ключом, чужой издатель,
отсутствие обязательного claim, истечение срока, подмена refresh-токена на
access, битая структура claims.

---

## 2. Авторизация: чью зону проверять

Ситуация. Есть биржа сверхурочных смен: кто-то публикует вакансию, кто-то
откликается, менеджер подтверждает. Вопрос — по чьему подразделению проверять
права подтверждающего?

Наивный ответ: по команде откликнувшегося. Это ошибка класса «подменённый
субъект» (confused deputy) — права проверяются относительно не того объекта,
и менеджер получает доступ к чужой вакансии, просто дождавшись отклика от
своего сотрудника.

Правильный ответ: по подразделению **вакансии**.

```python
def test_manager_exchange_confirm_uses_vacancy_subdiv_not_responder_team() -> None:
    """Attack: confirm-скоуп — subdiv вакансии, не managed_membership_ids."""
    subdiv_a = uuid.uuid4()
    subdiv_b = uuid.uuid4()
    actor = Actor(
        membership_id=MGR,
        role=Role.MANAGER,
        managed_team_ids=frozenset({TEAM_A}),
        managed_membership_ids=frozenset({MEMBER_A}),
        managed_team_subdivision_ids=frozenset({subdiv_a}),
    )
    OvertimeExchangeService._authorize_vacancy_subdivision(
        actor, Capability.EXCHANGE_CONFIRM, subdivision_id=subdiv_a,
    )
    with pytest.raises(OutOfScopeError):
        OvertimeExchangeService._authorize_vacancy_subdivision(
            actor, Capability.EXCHANGE_CONFIRM, subdivision_id=subdiv_b,
        )
```

На что смотреть: актор описан явным объектом со своими зонами
(`managed_team_ids`, `managed_membership_ids`, `managed_team_subdivision_ids`),
и решение принимает сервисный слой. Ручка не может «случайно» отдать лишнее,
потому что фильтрация выше по стеку в решении не участвует.

Всего в этом файле 19 таких проверок, ещё 15 — в соседнем, на выход за зону
ответственности по каждой ручке отдельно.

---

## 3. Страж полноты: защита, которая не забывается

Проблема любого правила «каждая ручка обязана объявить права» — оно живёт ровно
до первой ручки, которую добавили в пятницу вечером. Дальше правило есть в
документации и отсутствует в коде.

Решение — тест, который обходит все зарегистрированные маршруты приложения и
падает со списком нарушителей.

```python
def test_every_route_declares_permissions(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app()

    unprotected = [
        f"{sorted(route.methods or ())} {route.path}"
        for route in app.routes
        if isinstance(route, APIRoute) and not _declares_permissions(route)
    ]

    assert not unprotected, (
        "Ручки без явного объявления прав "
        "(require_role/require_min_role/allow_unauthenticated): "
        f"{unprotected}"
    )


def _declares_permissions(route: APIRoute) -> bool:
    return any(
        getattr(dependency.call, PERMISSION_MARKER_ATTRIBUTE, False)
        for dependency in route.dependant.dependencies
    )
```

Публичные ручки тоже обязаны объявиться, через явный маркер
`allow_unauthenticated`. Забыть права и забыть объявить открытость — разные
вещи; вторая видна на код-ревью, первая молча создаёт дыру.

Это один из нескольких стражей полноты в проекте: тот же приём закрывает реестр
прав, реестр уведомлений и таблицу лимитов запросов.

---

## 4. Гонка: удаление против подтверждения

Менеджер удаляет смену. Одновременно другой менеджер подтверждает отметку о
приходе на эту же смену. Два процесса берут одни и те же строки в разном
порядке — прямой путь к взаимной блокировке (deadlock), а при неаккуратно
расставленных блокировках ещё и к рассогласованному финалу: смена удалена,
отметка подтверждена.

```python
async def test_concurrent_delete_vs_approve_no_deadlock_terminal_consistent(...):
    """S3-RACE: delete∥approve — без deadlock; финал terminal и согласован."""
    ...
    async def _delete() -> object:
        uow = await uow_factory.create_tenant(provisioned_tenant)
        async with uow:
            return await make_service(ApprovalService, uow).delete_shift(
                org.manager_actor, shift_id, confirm=True,
            )

    async def _approve() -> object:
        uow = await uow_factory.create_tenant(provisioned_tenant)
        async with uow:
            return await make_service(ApprovalService, uow).approve(
                org.manager_actor, clock_in_id,
            )

    results = await asyncio.gather(_delete(), _approve(), return_exceptions=True)
    hard = [
        r for r in results
        if isinstance(r, BaseException)
        and not isinstance(r, (
            ShiftAlreadyDeletedError,
            AttendanceAlreadyDecidedError,
            ShiftDeleteGoneError,
        ))
    ]
    assert not hard, hard

    shift = await queries.shift(shift_id)
    mark = await queries.attendance(clock_in_id)
    if shift.status is ShiftStatus.CANCELLED:
        assert shift.approval_status is None
        assert mark.status is AttendanceStatus.REJECTED
    else:
        assert mark.status is AttendanceStatus.APPROVED
        assert not is_shift_in_credit(shift.approval_status)
```

Что здесь проверяется:

1. **Каждый процесс — своя единица работы** (`uow_factory.create_tenant`), то
   есть отдельная транзакция и отдельное соединение. Гонка настоящая.
2. **Доменные исключения разрешены, технические — нет.** «Смена уже удалена» —
   нормальный исход проигравшего. Взаимная блокировка или ошибка драйвера
   попадёт в список `hard`, и тест упадёт.
3. **Проверяется согласованность финала; победитель роли не играет.**
   Допустимых исходов два, и в каждом состояние смены и состояние отметки
   сходятся друг с другом. Если удаление победило — отметка отклонена и не
   висит подтверждённой на удалённой смене.

Тестов этого класса в проекте 180: параллельные пополнения баланса без потери
обновления, двойное решение по заявке, повторное использование refresh-токена,
гонка в OAuth-колбэке.

---

## 5. Ошибки как контракт API

Единый корень иерархии. Классовые атрибуты задают всё поведение ошибки на
границе API, наследнику остаётся их переопределить.

```python
class WmsError(Exception):
    """Корень иерархии прикладных ошибок приложения."""

    code: str = "UNKNOWN_ERROR"
    """Стабильный машинный код ошибки (идёт в тело ответа API)."""

    http_status: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    """HTTP-статус, в который транслируется ошибка на границе API."""

    public_message: str = "Внутренняя ошибка сервера"
    """Безопасное сообщение для клиента (без внутренних деталей)."""

    headers: dict[str, str] | None = None
    """Дополнительные заголовки ответа (например, Retry-After у 429)."""

    public_field: str | None = None
    """Поле запроса, к которому относится ошибка (клиент показывает её у поля)."""

    def __init__(self, internal_message: str | None = None) -> None:
        self.internal_message = internal_message or self.public_message
        super().__init__(self.internal_message)
```

Наследник объявляет только отличия:

```python
class InvalidShiftPeriodError(ShiftAssignmentError):
    """Плановое окончание смены не позже планового начала (inverted window)."""

    code = "SHIFT_INVALID_WINDOW"
    http_status = status.HTTP_400_BAD_REQUEST
    public_message = "Конец должен быть позже начала"
    public_field = "planned_end"

    def __init__(self) -> None:
        super().__init__("planned_end должен быть позже planned_start")
```

Трансляцию в HTTP делает один обработчик на всё приложение:

```python
@app.exception_handler(WmsError)
async def handle_wms_error(_request: Request, exc: WmsError) -> JSONResponse:
    log = (
        logger.error
        if exc.http_status >= status.HTTP_500_INTERNAL_SERVER_ERROR
        else logger.warning
    )
    log(
        "app.domain_error",
        code=exc.code,
        http_status=exc.http_status,
        internal_message=exc.internal_message,
    )
    body = {"code": exc.code, "message": exc.public_message}
    if exc.public_field is not None:
        body["field"] = exc.public_field
    return JSONResponse(
        status_code=exc.http_status,
        content=body,
        headers=exc.headers,
    )
```

Четыре следствия:

- **Два сообщения разведены.** Внутреннее уходит в лог, публичное — клиенту.
  Утечка деталей реализации требует сознательного усилия.
- **`public_field` доносит ошибку до нужного поля формы.** Клиент кладёт текст
  под конкретный инпут и возвращает пользователя к нужному шагу, вместо
  безадресного баннера «что-то пошло не так».
- **Уровень лога выводится из статуса.** Ошибки клиента (4xx) не засоряют канал
  для настоящих аварий, серверные пишутся как `error`.
- **Роутеры и сервисы свободны от маппинга.** Ни одной таблицы соответствий
  «исключение → статус», разъезжающейся по кодовой базе.

Всего в проекте 269 классов доменных исключений на этой иерархии.
