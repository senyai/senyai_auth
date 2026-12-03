from __future__ import annotations
from typing import AsyncGenerator, TypedDict, cast
from pyasn1.type import univ, tag, namedtype, namedval, constraint
from httpx2 import AsyncClient, ConnectError
from .ldap_types import LDAPString
from .ldap import parse_dn, DN
from .logger import create_logger
from .ldap_types import LDAPMessage
from .. import server_ldap
from urllib.parse import quote

logger = create_logger(__name__)
maxInt = univ.Integer(2147483647)


class SudoGroup(TypedDict):
    cn: str
    gidNumber: int
    memberUids: list[str]
    record: dict[str, str | list[str]]


class SudoUser(TypedDict):
    uid: str
    uidNumber: int
    gidNumber: int
    cn: str
    homeDirectory: str
    loginShell: str
    sshKeys: list[str]


class LDAPUser(TypedDict):
    username: str
    display_name: str
    email: str
    permissions: list[str]
    ssh_keys: list[str]


class AttributeValueAssertion(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("attributeDesc", LDAPString()),
        namedtype.NamedType("assertionValue", univ.OctetString()),
    )


class AttributeDescription(LDAPString):
    pass


class LDAPDN(LDAPString):
    pass


class Referral(univ.SequenceOf):
    componentType = LDAPString()


class AttributeValue(univ.OctetString):
    pass


class AttributeDescriptionList(univ.SequenceOf):
    componentType = AttributeDescription()


class Attribute(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("type", AttributeDescription()),
        namedtype.NamedType(
            "vals", univ.SetOf(componentType=AttributeValue())
        ),
    )


class PartialAttributeList(univ.SequenceOf):
    componentType = Attribute()


class SubstringFilter(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("type", AttributeDescription()),
        namedtype.NamedType(
            "substrings",
            univ.SequenceOf(
                componentType=univ.Choice(
                    componentType=namedtype.NamedTypes(
                        namedtype.NamedType(
                            "initial",
                            LDAPString().subtype(
                                implicitTag=tag.Tag(
                                    tag.tagClassContext, tag.tagFormatSimple, 0
                                )
                            ),
                        ),
                        namedtype.NamedType(
                            "any",
                            LDAPString().subtype(
                                implicitTag=tag.Tag(
                                    tag.tagClassContext, tag.tagFormatSimple, 1
                                )
                            ),
                        ),
                        namedtype.NamedType(
                            "final",
                            LDAPString().subtype(
                                implicitTag=tag.Tag(
                                    tag.tagClassContext, tag.tagFormatSimple, 2
                                )
                            ),
                        ),
                    )
                )
            ),
        ),
    )

    def build(self):
        type_ = self["type"].asOctets().decode()
        substrings = {}
        for substring in self["substrings"]:
            name = substring.getName()
            value = substring[name].asOctets().decode()
            substrings[name] = value
        return {
            "op": type_,
            "substrings": substrings,
        }


class MatchingRuleAssertion(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.OptionalNamedType(
            "matchingRule",
            LDAPString().subtype(
                implicitTag=tag.Tag(
                    tag.tagClassContext, tag.tagFormatSimple, 1
                )
            ),
        ),
        namedtype.OptionalNamedType(
            "type",
            AttributeDescription().subtype(
                implicitTag=tag.Tag(
                    tag.tagClassContext, tag.tagFormatSimple, 2
                )
            ),
        ),
        namedtype.NamedType(
            "matchValue",
            univ.OctetString().subtype(
                implicitTag=tag.Tag(
                    tag.tagClassContext, tag.tagFormatSimple, 3
                )
            ),
        ),
        namedtype.DefaultedNamedType(
            "dnAttributes",
            univ.Boolean()
            .subtype(
                implicitTag=tag.Tag(
                    tag.tagClassContext, tag.tagFormatSimple, 4
                )
            )
            .subtype(value=0),
        ),
    )


def _filter_build(self):
    op = self.getName()
    if op in ("and", "or"):
        return {"op": op, "operands": [item.build() for item in self[op]]}
    if op == "equalityMatch":
        return {
            "op": "=",
            "lhs": self[op]["attributeDesc"].asOctets().decode(),
            "rhs": self[op]["assertionValue"].asOctets().decode(),
        }
    if op == "not":
        return {"op": "!", "rhs": self[op].build()}
    if op == "substrings":
        return {"op": "substrings", "rhs": self[op].build()}
    if op == "present":
        return {"op": "has", "attr": self[op].asOctets().decode()}

    raise NotImplementedError(op)


# Ugly hack to handle recursive Filter reference (up to 3-levels deep).
# fmt: off

class FilterTail(univ.Choice):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('equalityMatch', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 3))),
        namedtype.NamedType('substrings', SubstringFilter().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 4))),
        namedtype.NamedType('greaterOrEqual', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 5))),
        namedtype.NamedType('lessOrEqual', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 6))),
        namedtype.NamedType('present', AttributeDescription().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 7))),
        namedtype.NamedType('approxMatch', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 8))),
        namedtype.NamedType('extensibleMatch', MatchingRuleAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 9)))
    )

    def build(self):
        op = self.getName()
        if op == "equalityMatch":
            return {
                "op": "=",
                "lhs": self[op]["attributeDesc"].asOctets().decode(),
                "rhs": self[op]["assertionValue"].asOctets().decode(),
            }
        if op == "present":
            return {
                "op": "has",
                "attr": self[op].asOctets().decode()
            }
        raise NotImplementedError(op)


def _create_filter_class(cls_name: str, parent_filter: type[univ.Choice]):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('and', univ.SetOf(componentType=parent_filter()).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0))),
        namedtype.NamedType('or', univ.SetOf(componentType=parent_filter()).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1))),
        namedtype.NamedType('not',
                            parent_filter().subtype(implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 2))),
        namedtype.NamedType('equalityMatch', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 3))),
        namedtype.NamedType('substrings', SubstringFilter().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 4))),
        namedtype.NamedType('greaterOrEqual', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 5))),
        namedtype.NamedType('lessOrEqual', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 6))),
        namedtype.NamedType('present', AttributeDescription().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 7))),
        namedtype.NamedType('approxMatch', AttributeValueAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 8))),
        namedtype.NamedType('extensibleMatch', MatchingRuleAssertion().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 9)))
    )

    return type(
        cls_name,
        (univ.Choice,),
        {"componentType": componentType,
         "build": _filter_build
         }

    )

Filter4 = _create_filter_class("Filter4", FilterTail)
Filter3 = _create_filter_class("Filter3", Filter4)
Filter2 = _create_filter_class("Filter2", Filter3)
Filter = _create_filter_class("Filter", Filter2)

# End of Filter hack

class LDAPResult(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('resultCode', univ.Enumerated(
            namedValues=namedval.NamedValues(('success', 0), ('operationsError', 1), ('protocolError', 2),
                                             ('timeLimitExceeded', 3), ('sizeLimitExceeded', 4), ('compareFalse', 5),
                                             ('compareTrue', 6), ('authMethodNotSupported', 7),
                                             ('strongAuthRequired', 8), ('reserved-9', 9), ('referral', 10),
                                             ('adminLimitExceeded', 11), ('unavailableCriticalExtension', 12),
                                             ('confidentialityRequired', 13), ('saslBindInProgress', 14),
                                             ('noSuchAttribute', 16), ('undefinedAttributeType', 17),
                                             ('inappropriateMatching', 18), ('constraintViolation', 19),
                                             ('attributeOrValueExists', 20), ('invalidAttributeSyntax', 21),
                                             ('noSuchObject', 32), ('aliasProblem', 33), ('invalidDNSyntax', 34),
                                             ('reserved-35', 35), ('aliasDereferencingProblem', 36),
                                             ('inappropriateAuthentication', 48), ('invalidCredentials', 49),
                                             ('insufficientAccessRights', 50), ('busy', 51), ('unavailable', 52),
                                             ('unwillingToPerform', 53), ('loopDetect', 54), ('namingViolation', 64),
                                             ('objectClassViolation', 65), ('notAllowedOnNonLeaf', 66),
                                             ('notAllowedOnRDN', 67), ('entryAlreadyExists', 68),
                                             ('objectClassModsProhibited', 69), ('reserved-70', 70),
                                             ('affectsMultipleDSAs', 71), ('other', 80), ('reserved-81', 81),
                                             ('reserved-82', 82), ('reserved-83', 83), ('reserved-84', 84),
                                             ('reserved-85', 85), ('reserved-86', 86), ('reserved-87', 87),
                                             ('reserved-88', 88), ('reserved-89', 89), ('reserved-90', 90)))),
        namedtype.NamedType('matchedDN', LDAPDN()),
        namedtype.NamedType('diagnosticMessage', LDAPString()),
        namedtype.OptionalNamedType('referral', Referral().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 3)))
    )


# fmt: on


class SearchResultDone(LDAPResult):
    tagSet = univ.Sequence.tagSet.tagImplicitly(
        tag.Tag(tag.tagClassApplication, tag.tagFormatConstructed, 5)
    )


class SearchRequest(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(
        tag.Tag(tag.tagClassApplication, tag.tagFormatConstructed, 3)
    )

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("baseObject", LDAPDN()),
        namedtype.NamedType(
            "scope",
            univ.Enumerated(
                namedValues=namedval.NamedValues(
                    ("baseObject", 0), ("singleLevel", 1), ("wholeSubtree", 2)
                )
            ),
        ),
        namedtype.NamedType(
            "derefAliases",
            univ.Enumerated(
                namedValues=namedval.NamedValues(
                    ("neverDerefAliases", 0),
                    ("derefInSearching", 1),
                    ("derefFindingBaseObj", 2),
                    ("derefAlways", 3),
                )
            ),
        ),
        namedtype.NamedType(
            "sizeLimit",
            univ.Integer().subtype(
                subtypeSpec=constraint.ValueRangeConstraint(0, maxInt)
            ),
        ),
        namedtype.NamedType(
            "timeLimit",
            univ.Integer().subtype(
                subtypeSpec=constraint.ValueRangeConstraint(0, maxInt)
            ),
        ),
        namedtype.NamedType("typesOnly", univ.Boolean()),
        namedtype.NamedType("filter", Filter()),
        namedtype.NamedType("attributes", AttributeDescriptionList()),
    )

    @staticmethod
    def _error(diag: str) -> LDAPMessage:
        logger.warning(diag)
        return _create_search_result_done(result_code=1, diag=diag)

    async def process(
        self, api_client: AsyncClient
    ) -> AsyncGenerator[LDAPMessage, None]:
        dn = parse_dn(self["baseObject"].asOctets())
        logger.info(f"SearchRequest {dn} {self["baseObject"].asOctets()}")
        try:
            if dn.domain_components != server_ldap.DOMAIN.components:
                yield self._error(
                    diag=f"Invalid domain {dn.domain_components}"
                )
            elif (
                dn.organization_units == (b"users",)
                or dn.organization_units == ()
            ):
                async for data in self._search_users(api_client, dn):
                    yield data
            elif dn.organization_units == (b"projects",):
                async for data in self._search_projects(api_client):
                    yield data
            else:
                yield self._error(
                    diag=f"Unsupported organization units {dn.organization_units}",
                )
        except ConnectError as e:
            yield self._error(
                diag=f"api backend down ({e})",
            )

    async def _search_users(
        self, api_client: AsyncClient, dn: DN
    ) -> AsyncGenerator[LDAPMessage, None]:
        match self["filter"].build():
            case {
                "op": "and",
                "operands": [
                    {"lhs": "objectClass", "op": "=", "rhs": "account"},
                    {
                        "op": "or",
                        "operands": [
                            {
                                "lhs": "uid",
                                "op": "=",
                                "rhs": str() as username,
                            },
                            {
                                "lhs": "mail",
                                "op": "=",
                                "rhs": str() as username_mail,
                            },
                        ],
                    },
                ],
            } if (
                username == username_mail
            ):
                async for lm in self._find_user(api_client, username):
                    yield lm
            case {
                "op": "and",
                "operands": [
                    {"lhs": "objectClass", "op": "=", "rhs": "account"},
                    {
                        "op": "or",
                        "operands": [
                            {"attr": "uid", "op": "has"},
                            {"attr": "mail", "op": "has"},
                        ],
                    },
                ],
            }:
                async for lm in self._list_all_users(api_client):
                    yield lm
            case {"op": "=", "lhs": "memberOf", "rhs": str() as rhs_dn_str}:
                rhs_dn = parse_dn(rhs_dn_str.encode())
                assert rhs_dn.common_name == b"admin", rhs_dn.common_name
                assert rhs_dn.organization_units == (b"groups",)
                assert dn.user_name is not None, "client problem"
                async for lm in self._find_user(
                    api_client, dn.user_name.decode(), only_admin=True
                ):
                    yield lm
            case {
                "op": "and",
                "operands": [
                    {"op": "=", "lhs": "objectClass", "rhs": "sudoRole"},
                    {
                        "op": "or",
                        "operands": operands,
                    },
                ],
            }:
                for operand in operands:
                    if operand["op"] == "=" and operand["lhs"] == "sudoHost":
                        host = operand["rhs"]
                        assert isinstance(host, str)
                        if (
                            ":" not in host
                            and "." not in host
                            and host != "ALL"
                        ):
                            async for lm in self._find_sudo_roles(
                                api_client, host
                            ):
                                yield lm
                            break
            case {
                "op": "and",
                "operands": [
                    {
                        "op": "=",
                        "lhs": "uid" | "uidNumber",
                        "rhs": str() as username,
                    },
                    {"op": "=", "lhs": "objectclass", "rhs": "posixAccount"},
                    *_,
                ],
            }:
                async for lm in self._find_posix_account(api_client, username):
                    yield lm
            case {
                "op": "and",
                "operands": [
                    {"op": "=", "lhs": "memberuid", "rhs": str() as username},
                    {"op": "=", "lhs": "objectClass", "rhs": "posixGroup"},
                    *_,
                ],
            }:
                async for lm in self._find_posix_groups(api_client, username):
                    yield lm
            case {
                "op": "and",
                "operands": [
                    {"op": "=", "lhs": "gidNumber", "rhs": str() as gid},
                    {"op": "=", "lhs": "objectClass", "rhs": "posixGroup"},
                    *_,
                ],
            }:
                async for lm in self._find_posix_group(gid):
                    yield lm
            case unknown_query:
                msg = f"query {unknown_query} not implemented"
                yield self._error(msg)

    async def _list_all_users(self, api_client: AsyncClient):
        res = await api_client.get(f"/ldap/users/git")
        assert res.status_code == 200, (res.status_code, res)
        for user in cast(list[LDAPUser], res.json()):
            username = user["username"]
            yield _create_search_result_entry(
                dn=f"uid={username},{server_ldap.DOMAIN.dc}",  # todo: escape
                attributes={
                    b"mail": [user["email"].encode()],
                    b"objectClass": [b"account", b"inetOrgPerson"],
                    b"uid": username.encode(),
                    b"cn": [user["display_name"].encode()],
                    b"memberOf": [
                        f"cn={group},ou=groups,{server_ldap.DOMAIN.dc}".encode()
                        for group in user["permissions"]
                    ],
                },
            )
        yield _create_search_result_done()  # success

    async def _find_user(
        self,
        api_client: AsyncClient,
        username_or_email: str,
        only_admin: bool = False,
    ) -> AsyncGenerator[LDAPMessage, None]:
        res = await api_client.get(
            f"/ldap/find_user/git",
            params={"username_or_email": username_or_email},
        )
        if res.status_code == 200:
            user = cast(LDAPUser, res.json())
            username = user["username"]
            if not only_admin or "admin" in user["permissions"]:
                sshPublicKey = [pk.encode() for pk in user["ssh_keys"]]
                yield _create_search_result_entry(
                    dn=f"uid={username},{server_ldap.DOMAIN.dc}",  # todo: escape
                    attributes={
                        b"mail": [user["email"].encode()],
                        b"objectClass": [b"account", b"inetOrgPerson"],
                        b"uid": username.encode(),
                        b"cn": [user["display_name"].encode()],
                        b"SshPublicKey": sshPublicKey,
                    },
                )
        else:
            yield _create_search_result_done(
                result_code=1, diag=f"api status {res.status_code}"
            )
            return
        yield _create_search_result_done()  # success

    async def _find_sudo_roles(
        self, api_client: AsyncClient, host: str
    ) -> AsyncGenerator[LDAPMessage, None]:
        host = quote(host, safe="").replace(".", "%2E")
        url = f"/ldap/sudo_roles/{quote(host)}"
        res = await api_client.get(url)
        logger.info(f"GET {url}: {res.status_code}")
        if res.status_code == 200:
            sudo_roles = cast(list[SudoGroup], res.json())
            assert res.status_code == 200, (res.status_code, sudo_roles)
            for group in sudo_roles:
                record = {
                    key.encode(): (
                        value.encode()
                        if isinstance(value, str)
                        else [item.encode() for item in value]
                    )
                    for key, value in group["record"].items()
                }

                yield _create_search_result_entry(
                    dn=f"uid={group["cn"]},{server_ldap.DOMAIN.dc}",
                    attributes={
                        b"objectClass": [b"posixGroup", b"sudoRole"],
                        b"cn": group["cn"].encode(),
                        b"gidNumber": b"%d" % group["gidNumber"],
                        b"memberUid": [
                            uid.encode() for uid in group["memberUids"]
                        ],
                        b"memberUid": [
                            f"uid={uid},ou=Users,{server_ldap.DOMAIN.dc}".encode()
                            for uid in group["memberUids"]
                        ],
                        **record,
                    },
                )
        elif res.status_code != 404:
            yield _create_search_result_done(
                result_code=1, diag=f"api status {res.status_code}"
            )
            return
        yield _create_search_result_done()  # success

    async def _find_posix_account(
        self, api_client: AsyncClient, username: str
    ) -> AsyncGenerator[LDAPMessage, None]:
        username = quote(username, safe="").replace(".", "%2E")
        url = f"/ldap/sudo_posix_account/{quote(username)}"
        res = await api_client.get(url)
        logger.info(f"GET {url}: {res.status_code}")
        if res.status_code == 200:
            sudo_account = cast(SudoUser, res.json())
            assert res.status_code == 200, (res.status_code, sudo_account)
            uid = sudo_account["uid"]
            sshPublicKey = [pk.encode() for pk in sudo_account["sshKeys"]]
            yield _create_search_result_entry(
                dn=f"uid={uid},{server_ldap.DOMAIN.dc}",
                attributes={
                    b"objectClass": [b"top", b"posixAccount"],
                    b"uid": uid.encode(),
                    b"uidNumber": b"%d" % sudo_account["uidNumber"],
                    b"gidNumber": b"%d" % sudo_account["gidNumber"],
                    b"cn": sudo_account["cn"].encode(),
                    b"homeDirectory": sudo_account["homeDirectory"].encode(),
                    b"loginShell": sudo_account["loginShell"].encode(),
                    b"sshPublicKey": sshPublicKey,
                },
            )
        elif res.status_code != 404:
            yield _create_search_result_done(
                result_code=1, diag=f"api status {res.status_code}"
            )
            return
        yield _create_search_result_done()  # success

    async def _find_posix_groups(
        self, api_client: AsyncClient, username: str
    ) -> AsyncGenerator[LDAPMessage, None]:
        username = quote(username, safe="").replace(".", "%2E")
        url = f"/ldap/sudo_posix_groups/{quote(username)}"
        res = await api_client.get(url)
        logger.info(f"GET {url}: {res.status_code}")
        if res.status_code == 200:
            posix_groups = cast(list[SudoGroup], res.json())
            assert res.status_code == 200, (res.status_code, posix_groups)
            for group in posix_groups:
                cn = group["cn"]
                yield _create_search_result_entry(
                    dn=f"uid={cn},{server_ldap.DOMAIN.dc}",
                    attributes={
                        b"objectClass": [b"posixGroup", b"sudoRole"],
                        b"cn": cn.encode(),
                        b"gidNumber": b"%d" % group["gidNumber"],
                        b"memberUid": [
                            uid.encode() for uid in group["memberUids"]
                        ],
                        b"memberUid": [
                            f"uid={uid},ou=Users,{server_ldap.DOMAIN.dc}".encode()
                            for uid in group["memberUids"]
                        ],
                    },
                )
        elif res.status_code != 404:
            yield _create_search_result_done(
                result_code=1, diag=f"api status {res.status_code}"
            )
            return
        yield _create_search_result_done()  # success

    async def _find_posix_group(
        self, gid: str
    ) -> AsyncGenerator[LDAPMessage, None]:
        assert gid.isnumeric()
        gid_num = int(gid)
        if gid_num >= 40000:
            yield _create_search_result_done()  # no group exists - good!
        yield _create_search_result_done(
            result_code=1, diag=f"do not request gid `{gid_num}`"
        )

    async def _search_projects(
        self, api_client: AsyncClient
    ) -> AsyncGenerator[LDAPMessage, None]:
        match self["filter"].build():
            case {"op": "=", "lhs": "memberUid", "rhs": username}:
                logger.info(f"PROJECTS FOR {username!r}")
                res = await api_client.get(
                    f"/ldap/roles/git",
                    params={"username": username},
                )
                assert res.status_code == 200, res
                for name in res.json():  # list os strings
                    yield _create_search_result_entry(
                        dn=f"cn={name},{server_ldap.DOMAIN.dc}",  # todo: escape or remove
                        attributes={
                            b"objectClass": [b"top", b"groupOfNames"],
                            b"cn": name,
                            b"memberUid": [username],
                        },
                    )
            case unknown_query:
                logger.info(f"project query {unknown_query} not implemented")
        yield _create_search_result_done()  # success


class SearchResultEntry(univ.Sequence):
    tagSet = univ.Sequence.tagSet.tagImplicitly(
        tag.Tag(tag.tagClassApplication, tag.tagFormatConstructed, 4)
    )
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("objectName", LDAPDN()),
        namedtype.NamedType("attributes", PartialAttributeList()),
    )


def _create_search_result_done(
    result_code: int = 0,
    matched_dn: bytes = b"",
    diag: str = "",
) -> LDAPMessage:
    srd = SearchResultDone()
    srd["resultCode"] = result_code
    srd["matchedDN"] = matched_dn
    srd["diagnosticMessage"] = diag

    ldap_message = LDAPMessage()
    ldap_message["protocolOp"].setComponentByName("searchResDone", srd)
    return ldap_message


def _create_search_result_entry(
    dn: str, attributes: dict[bytes, bytes | list[bytes]]
) -> LDAPMessage:
    """Encode a SearchResultEntry response"""

    # Create SearchResultEntry
    sre = SearchResultEntry()
    sre["objectName"] = dn

    # Create attributes sequence
    attrs_seq = PartialAttributeList()

    for attr_type, values in attributes.items():
        attr = Attribute()
        attr["type"] = attr_type

        # Create SetOf values
        vals_set = univ.SetOf(componentType=AttributeValue())
        for value in values if isinstance(values, list) else [values]:
            vals_set.append(value)

        attr["vals"] = vals_set
        attrs_seq.append(attr)

    sre["attributes"] = attrs_seq

    ldap_message = LDAPMessage()
    ldap_message["protocolOp"].setComponentByName("searchResEntry", sre)
    return ldap_message
