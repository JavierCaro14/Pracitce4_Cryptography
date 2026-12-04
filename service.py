import time
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for, SKEW


class Service:
    def __init__(self, name: str, password: str):
        self.name = name
        self.password = password
        # Derive long-term key using keytab equivalent (string2key + salt_for)
        self.key = string2key(password, salt_for(name))
        # Replay cache: maps authenticator bytes to their timestamp
        self.replay_cache: dict[bytes, float] = {}

    def accept(self, ticket: bytes, authenticator: bytes, now: float | None = None) -> tuple[str, bytes]:
        """Returns (client name, ap_rep), or raises PermissionError."""
        if now is None:
            now = time.time()

        # Prune expired entries from the replay cache
        expired_keys = [auth for auth, t in self.replay_cache.items() if abs(t - now) > SKEW]
        for k in expired_keys:
            del self.replay_cache[k]

        # 1. Decrypt the ticket with the service's own key, and take the session key & client name from it.
        try:
            ticket_data = unpack(dec(self.key, ticket))
            # The KDC packs the service session key under 'skey' (as a hex string)
            session_key = bytes.fromhex(ticket_data['skey'])
            ticket_cname = ticket_data.get('cname') or ticket_data.get('client')
        except Exception as e:
            raise PermissionError("Failed to decrypt or parse service ticket") from e

        # 2. Decrypt the authenticator with that session key.
        try:
            auth_data = unpack(dec(session_key, authenticator))
            auth_cname = auth_data.get('cname')
            auth_time = auth_data.get('t')
        except Exception as e:
            raise PermissionError("Failed to decrypt or parse authenticator") from e

        # 3. Reject if the name inside differs from the name in the ticket.
        if auth_cname != ticket_cname:
            raise PermissionError("Client name mismatch between ticket and authenticator")

        # 4. Reject if its timestamp is more than SKEW seconds from now, either side.
        if abs(auth_time - now) > SKEW:
            raise PermissionError("Authenticator timestamp outside allowed clock skew")

        # C3: Replay cache check — reject exact repeats
        if authenticator in self.replay_cache:
            raise PermissionError("Replay attack detected: authenticator already used")

        # Store authenticator in replay cache
        self.replay_cache[authenticator] = auth_time

        # 5. Return the client's name and an AP-REP, enc(session_key, pack({'t': t})),
        # echoing the authenticator's timestamp so the client can check it.
        ap_rep = enc(session_key, pack({'t': auth_time}))
        return auth_cname, ap_rep