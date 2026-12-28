"""Native Stalwart account administration and worker JMAP discovery."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from heming.service_bindings import checked_endpoint
from heming.support import OPERATOR, Agent

from .native import administrator, basic, consumer, http, origin
from .session import Blocked, Json, Session, require, sha


def _call(
    s: Session, method: str, arguments: Json, login: tuple[str, str] | None = None
) -> Json:
    admin = login is None
    using = [
        "urn:ietf:params:jmap:core",
        "urn:stalwart:jmap" if admin else "urn:ietf:params:jmap:mail",
    ]
    if method.startswith(("Identity/", "EmailSubmission/")):
        using.append("urn:ietf:params:jmap:submission")
    api = s.jmap.get(login[0]) if login else None
    require(api or admin or not s.existing, "unverified_jmap")
    result = http(
        api or origin(s, "stalwart"),
        "" if api else "/jmap",
        trust=s.trust("stalwart"),
        method="POST",
        auth=basic(login or administrator(s, "stalwart")),
        body={"using": using, "methodCalls": [[method, arguments, "0"]]},
    )
    name, response, tag = result["methodResponses"][0]
    require(
        name == method
        and tag == "0"
        and not any(
            response.get(k) for k in ("notCreated", "notUpdated", "notDestroyed")
        ),
        "jmap_rejected",
    )
    return dict(response)


def _find(
    s: Session,
    kind: str,
    name: str,
    parent: str | None = None,
    *,
    ordinary: bool = False,
) -> str | None:
    ids = _call(s, f"x:{kind}/query", {})["ids"]
    if not ids:
        return None
    rows = _call(
        s,
        f"x:{kind}/get",
        {
            "ids": ids,
            "properties": ["id", "name"]
            + (["domainId"] if parent else [])
            + (["roles"] if ordinary else []),
        },
    )["list"]
    found = [
        row for row in rows if row["name"] == name and row.get("domainId") == parent
    ]
    require(len(found) <= 1, "mail_identity")
    if ordinary and found:
        require(found[0].get("roles") == {"@type": "User"}, "operator_account_role")
    return str(found[0]["id"]) if found else None


def domain(s: Session) -> str:
    """Create a private local delivery domain or bind an external one.

    Parameters
    ----------
    s
        Reconciliation session.

    Returns
    -------
    str
        Native domain ID.
    """
    name = s.request.mail_domain
    if s.existing:
        return s.observe("domain", name)

    def inspect() -> str | None:
        return _find(s, "Domain", name)

    if s.request.services["stalwart"].mode == "attach":
        found = inspect()
        require(found, "missing_attached_domain")
        s.note("domain", found, owner=s.request.services["stalwart"].owner)
        return str(found)
    manual = {"@type": "Manual"}
    return s.ensure(
        "domain",
        inspect,
        lambda: _call(
            s,
            "x:Domain/set",
            {
                "create": {
                    "domain": {
                        "name": name,
                        "certificateManagement": manual,
                        "dkimManagement": manual,
                        "dnsManagement": manual,
                    }
                }
            },
        ),
        attributes=name,
    )


def enroll(s: Session, agent: Agent, parent: str) -> Json:
    """Verify the account, public discovery URLs, and Houmao mailbox roles.

    Parameters
    ----------
    s
        Active session.
    agent
        Logical worker being enrolled.
    parent
        Native domain ID.

    Returns
    -------
    dict of str to Any
        Separate worker route and credential files.
    """
    box = _worker(s, agent.agent_id, parent)
    provider = s.request.services["stalwart"]
    return {
        "mail.json": {
            "address": box.address,
            "account_id": box.account,
            "discovery_url": provider.client_url("jmap"),
            "credential_file": agent.worker_dir + "/.heming/mail-credential.json",
            "roles": sorted(box.roles),
        },
        "mail-credential.json": {"password": box.login[1]},
    }


@dataclass(frozen=True)
class _Mailbox:
    account: str
    login: tuple[str, str] = field(repr=False)
    roles: dict[str, str]

    @property
    def address(self) -> str:
        return self.login[0]


def _address(s: Session, actor: str) -> str:
    address = (
        s.request.operator_mail_address
        if actor == OPERATOR
        else next(a.mail_address for a in s.request.agents if a.agent_id == actor)
    )
    assert address
    return address


def _worker(s: Session, agent_id: str, parent: str) -> _Mailbox:
    key = "mailbox/" + agent_id
    return _enroll(
        s, key, _address(s, agent_id).split("@")[0], parent, "roles/" + agent_id
    )


def _account(s: Session, actor: str) -> Json:
    data = s.inputs("stalwart")
    record = (
        data.get("operator") if actor == OPERATOR else data.get("agents", {}).get(actor)
    )
    require(
        isinstance(record, dict)
        and all(
            isinstance(record.get(k), str) and record[k]
            for k in ("address", "password", "account_id")
        )
        and record["address"].count("@") == 1
        and record["address"] == _address(s, actor),
        "missing_mail_access",
    )
    assert isinstance(record, dict)
    return dict(record)


def _operator_name(s: Session) -> str:
    return _address(s, OPERATOR).split("@")[0]


def operator(s: Session, parent: str) -> tuple[_Mailbox, str]:
    """Enroll and verify an ordinary, run-owned sender in the selected mail domain.

    Parameters
    ----------
    s
        Support session.
    parent
        Verified native domain ID.

    Returns
    -------
    tuple of (_Mailbox, str)
        Private mailbox and authorized JMAP identity ID.
    """
    box = _enroll(s, "operator/mailbox", _operator_name(s), parent, "operator/roles")
    s.note("operator/address", box.address, parent=box.account)
    s.step = "operator/identity"
    identities = _call(s, "Identity/get", {"accountId": box.account}, box.login)["list"]
    matches = [
        i["id"] for i in identities if i["email"].casefold() == box.address.casefold()
    ]
    require(len(matches) == 1 and matches[0], "operator_sender")
    sender = str(matches[0])
    s.note("operator/identity", sender, parent=box.account)
    return box, sender


def _enroll(s: Session, key: str, name: str, parent: str, roles_key: str) -> _Mailbox:
    address = name + "@" + s.request.mail_domain
    public = s.request.services["stalwart"].endpoint

    def create() -> None:
        user = {
            "@type": "User",
            "name": name,
            "domainId": parent,
            "credentials": {
                "0": {"@type": "Password", "secret": s.password(key, True)}
            },
            "roles": {"@type": "User"},
            "aliases": {},
        }
        _call(s, "x:Account/set", {"create": {"member": user}})

    is_operator = key == "operator/mailbox"
    if s.existing:
        record = _account(s, OPERATOR if is_operator else key.split("/")[1])
        native = record["account_id"]
        address = record["address"]
        login = (address, record["password"])
    else:
        native = s.ensure(
            key,
            lambda: _find(s, "Account", name, parent, ordinary=is_operator),
            create,
            parent=parent,
            secret=True,
        )
        login = address, s.password(key)
    attached = s.request.services["stalwart"].mode == "attach"
    if attached:
        discovery = consumer(s, "stalwart")
        session = http(
            discovery, "", auth=basic(login), trust=s.trust("stalwart"), discovery=True
        )
    else:
        discovery = public
        session = http(
            origin(s, "stalwart"),
            "/.well-known/jmap",
            auth=basic(login),
            discovery=True,
        )
    require(
        isinstance(session, dict)
        and isinstance(session.get("apiUrl"), str)
        and isinstance(session.get("primaryAccounts"), dict)
        and isinstance(session.get("accounts"), dict),
        "invalid_jmap_response",
    )
    try:
        api = checked_endpoint(session["apiUrl"], "jmap")
    except ValueError:
        raise Blocked("jmap_origin") from None
    require(
        urlsplit(api)[:2] == urlsplit(discovery)[:2]
        and all(
            field not in session
            or urlsplit(session[field])[:2] == urlsplit(discovery)[:2]
            for field in ("downloadUrl", "uploadUrl", "eventSourceUrl")
        ),
        "jmap_origin",
    )
    if attached:
        s.jmap[address] = api
    account = str(session["primaryAccounts"].get("urn:ietf:params:jmap:mail", ""))
    require(
        account == native
        and account in session["accounts"]
        and not session["accounts"][account].get("isReadOnly"),
        "jmap_account",
    )
    if is_operator or attached:
        require(
            session["primaryAccounts"].get("urn:ietf:params:jmap:submission")
            == account,
            "operator_submission_account",
        )
    # Houmao archives delivered mail. Only the owner can supply a missing
    # folder on a pre-issued mailbox. Operator delivery uses the Sent copy.
    roles: tuple[str, ...]
    if is_operator:
        roles = ("inbox", "sent", "drafts")
    elif s.existing:
        roles = ("inbox", "sent", "drafts", "archive")
    else:
        roles = ("inbox", "sent", "archive")
    bindings: dict[str, str] = {}

    def missing() -> list[str]:
        rows = _call(s, "Mailbox/get", {"accountId": account}, login)["list"]
        bindings.clear()
        for row in rows:
            role = row.get("role")
            if role in roles or (s.existing and role == "archive"):
                require(role not in bindings and row["id"], "mailbox_role_conflict")
                bindings[role] = row["id"]
        return [role for role in roles if role not in bindings]

    # A new account may already have some or all default roles.
    needed = missing()
    if needed:
        if not s.applying or s.existing:
            s.step = roles_key + "/" + ",".join(needed)
            raise Blocked("missing_mailbox_roles")
        s.step = roles_key
        changes = {role: {"name": role.title(), "role": role} for role in needed}
        s.db.execute(
            "INSERT OR IGNORE INTO resources VALUES (?,?,?,'intent',NULL,?,NULL,'')",
            (s.service, s.step, s.request.revision, account),
        )
        s.wrote = True
        _call(s, "Mailbox/set", {"accountId": account, "create": changes}, login)
        require(not missing(), "missing_mailbox_roles")
    if s.existing:
        s.observe(key, account, parent=parent, secret=True, attributes=address)
        s.observe(
            roles_key, account, parent=parent, attributes=str(sorted(bindings.items()))
        )
        return _Mailbox(account, login, bindings)
    if s.applying:
        s.db.execute(
            "UPDATE resources SET status='ready', native=? WHERE service=? AND key=?",
            (account, s.service, roles_key),
        )
    s.note(roles_key, account, parent=parent)
    return _Mailbox(account, login, {role: bindings[role] for role in roles})


def retire(s: Session, agent: Agent) -> None:
    """Invalidate owned login credentials, preserving mail and account IDs.

    Parameters
    ----------
    s
        Session.
    agent
        Departing member.
    """
    key = "mailbox/" + agent.agent_id
    _revoke(s, key, _address(s, agent.agent_id).split("@")[0])


def revoke_operator(s: Session) -> None:
    """Disable the run-owned operator login while keeping the mailbox.

    Parameters
    ----------
    s
        Closeout session.
    """
    _revoke(s, "operator/mailbox", _operator_name(s))


def _revoke(s: Session, key: str, name: str) -> None:
    def revoke() -> None:
        record = s.lookup(key)
        assert record and record[1]
        parent = _find(s, "Domain", s.request.mail_domain)
        require(
            parent and _find(s, "Account", name, parent) == record[1], "mail_identity"
        )
        attached = s.request.services["stalwart"].mode == "attach"
        url = consumer(s, "stalwart") if attached else origin(s, "stalwart")
        path = "" if attached else "/.well-known/jmap"
        auth = basic((name + "@" + s.request.mail_domain, s.password(key)))
        if (
            http(
                url,
                path,
                auth=auth,
                trust=s.trust("stalwart"),
                discovery=True,
                absent=(401, 403),
            )
            is not None
        ):
            _call(s, "x:Account/set", {"update": {record[1]: {"credentials": {}}}})
            require(
                http(
                    url,
                    path,
                    auth=auth,
                    trust=s.trust("stalwart"),
                    discovery=True,
                    absent=(401, 403),
                )
                is None,
                "mail_access_active",
            )

    s.revoke(key, revoke)


def announce(
    s: Session, namespace: str, recipients: list[str], operation_id: str, text: str
) -> str:
    """Submit one individually addressed notice as the verified ordinary user.

    Parameters
    ----------
    s
        Active session.
    namespace
        Selected mail domain.
    recipients
        Single active recipient ID.
    operation_id
        Stable operation identifier for Message-ID derivation.
    text
        Plain-text body of the notice.

    Returns
    -------
    str
        Internet Message-ID shared by the sent and delivered copies.
    """
    require(
        len(recipients) == 1 and namespace == s.request.mail_domain, "mail_recipient"
    )
    parent = domain(s)
    box, sender = operator(s, parent)
    recipient = _worker(s, recipients[0], parent)
    s.step = "operator/send"
    message_id = sha(operation_id.encode()) + "@" + namespace
    draft = {
        "mailboxIds": {box.roles["drafts"]: True},
        "keywords": {"$draft": True},
        "messageId": [message_id],
        "from": [{"name": OPERATOR, "email": box.address}],
        "to": [{"email": recipient.address}],
        "subject": "Fleet notice",
        "textBody": [{"partId": "body", "type": "text/plain"}],
        "bodyValues": {"body": {"value": text}},
    }
    staged = _call(
        s,
        "Email/set",
        {"accountId": box.account, "create": {"draft": draft}},
        box.login,
    )
    email = staged["created"]["draft"]["id"]
    result = _call(
        s,
        "EmailSubmission/set",
        {
            "accountId": box.account,
            "create": {"notice": {"identityId": sender, "emailId": email}},
            "onSuccessUpdateEmail": {
                "#notice": {
                    "mailboxIds": {box.roles["sent"]: True},
                    "keywords": {"$seen": True},
                }
            },
        },
        box.login,
    )
    require(result["created"]["notice"]["id"], "mail_submission")
    return message_id


def _message(
    row: Json, box: _Mailbox, addresses: dict[str, str], viewer: str
) -> Json | None:
    source = row.get("from") or []
    targets = row.get("to") or []
    if len(source) != 1 or len(targets) != 1 or not row.get("messageId"):
        return None
    author = addresses.get(source[0]["email"].casefold())
    target = addresses.get(targets[0]["email"].casefold())
    if not author or not target or author == target or OPERATOR not in (author, target):
        return None
    outgoing = viewer == author and viewer == OPERATOR
    if not outgoing and viewer != target:
        return None
    # Workers may archive a notice before the host's first reconciliation.
    # Only the sender's Sent copy and the recipient's own folders count.
    roles = ("sent",) if outgoing else ("inbox", "archive")
    if row["keywords"].get("$draft") or not any(
        row["mailboxIds"].get(box.roles[role]) for role in roles if role in box.roles
    ):
        return None
    parts = [row["bodyValues"][body["partId"]] for body in row["textBody"]]
    if not parts or any(
        part.get("isTruncated") or part.get("isEncodingProblem") for part in parts
    ):
        return None
    text = "\n".join(part["value"] for part in parts).replace("\r\n", "\n")
    return {
        "id": row["messageId"][0],
        "by": author,
        "to": [target],
        "ts": row["receivedAt"],
        "text": text,
        "read": bool(row["keywords"].get("$seen")) if not outgoing else False,
    }


def history(
    s: Session,
    namespace: str,
    workers: set[str],
    recipient: str | None,
    cursor: str | None,
) -> Json:
    """Inspect directed mail without marking it as read or accepting drafts.

    Parameters
    ----------
    s
        Active session.
    namespace
        Selected domain.
    workers
        Allowed worker IDs.
    recipient
        Optional recipient ID to inspect.
    cursor
        Optional JMAP Email pagination anchor.

    Returns
    -------
    dict of str to Any
        Matching user-visible copies with the next older JMAP Email anchor.
    """
    del namespace
    parent = domain(s)
    operator_box, _ = operator(s, parent)
    box = _worker(s, recipient, parent) if recipient else operator_box
    addresses = {
        (
            _account(s, worker)["address"].casefold()
            if s.existing
            else _address(s, worker).casefold()
        ): worker
        for worker in workers
    }
    addresses[operator_box.address.casefold()] = OPERATOR
    s.step = "operator/inbox"
    roles = ["inbox", "archive"] if recipient else ["inbox", "sent", "archive"]
    query: Json = {
        "accountId": box.account,
        "filter": {
            "operator": "OR",
            "conditions": [
                {"inMailbox": box.roles[r]} for r in roles if r in box.roles
            ],
        },
        "sort": [{"property": "receivedAt", "isAscending": False}],
        "limit": 51,
    }
    if cursor:
        query.update(anchor=cursor, anchorOffset=1)
    ids = _call(s, "Email/query", query, box.login)["ids"]
    messages = []
    if ids:
        rows = _call(
            s,
            "Email/get",
            {
                "accountId": box.account,
                "ids": ids[:50],
                "properties": [
                    "id",
                    "messageId",
                    "from",
                    "to",
                    "receivedAt",
                    "mailboxIds",
                    "keywords",
                    "textBody",
                    "bodyValues",
                ],
                "fetchTextBodyValues": True,
            },
            box.login,
        )["list"]
        for row in rows:
            message = _message(row, box, addresses, recipient or OPERATOR)
            if message:
                messages.append(message)
    return {"messages": messages, "next_cursor": ids[49] if len(ids) > 50 else None}
