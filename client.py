import time
from p4_kdc import enc, dec, pack, unpack, string2key, salt_for, SKEW


def as_exchange(kdc, principal: str, password: str) -> tuple[bytes, bytes]:
    """Pre-authenticate. Returns (tgt, session_key)."""
    salt = salt_for(principal)
    client_key = string2key(password, salt)

    # Preauth: enc(K_client, pack({'t': time.time()}))
    preauth, _ = make_authenticator(client_key, principal)

    # kdc.as_req devuelve una tupla: (tgt, enc_part)
    tgt, enc_part = kdc.as_req(principal, preauth)

    # Desencriptar enc_part para extraer la session_key hexadecimal
    rep = unpack(dec(client_key, enc_part))
    session_key = bytes.fromhex(rep['skey'])

    return tgt, session_key


def make_authenticator(key: bytes, cname: str, t: float | None = None) -> tuple[bytes, float]:
    """Crea un autenticador: enc(key, pack({'cname': cname, 't': t})), y el timestamp usado."""
    if t is None:
        t = time.time()
    
    auth_dict = {'cname': cname, 't': t}
    authenticator_bytes = enc(key, pack(auth_dict))
    
    return authenticator_bytes, t


def tgs_exchange(kdc, tgt: bytes, session_key: bytes, cname: str, service: str) -> tuple[bytes, bytes]:
    """Solicita un ticket de servicio al TGS. Devuelve (service_ticket, service_session_key)."""
    authenticator, _ = make_authenticator(session_key, cname)

    # kdc.tgs_req recibe tres argumentos posicionales y devuelve (ticket, enc_part)
    ticket, enc_part = kdc.tgs_req(tgt, authenticator, service)

    # Desencriptar enc_part con la session_key del AS-TGS para obtener la session_key del servicio
    rep = unpack(dec(session_key, enc_part))
    service_session_key = bytes.fromhex(rep['skey'])

    return ticket, service_session_key


def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    """Autenticación mutua: True solo si el servicio prueba que posee la clave."""
    try:
        decrypted_rep = unpack(dec(service_session_key, ap_rep))
        t_received = decrypted_rep.get('t')
        if t_received is None:
            return False
        return abs(t_received - t_sent) <= SKEW
    except Exception:
        return False