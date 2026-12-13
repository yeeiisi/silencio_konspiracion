import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import urllib.parse
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    TIENE_ARGON2 = True
except ImportError:
    TIENE_ARGON2 = False

# ==============================================================================
# CONFIGURACION Y ALMACENAMIENTO DEL SERVIDOR (EN MEMORIA)
# ==============================================================================
USUARIOS_PERMITIDOS = {"alice", "bob"}
USUARIOS_REGISTRADOS = {}  # user -> {sal_1, v_hash, r, dev_pub, user_pub, intentos, token}
RETOS_ACTIVOS = {}         # user -> reto_b64
MENSAJES = []              # lista de {from, msg}

# Estado de la ronda DH actual (vinculado a un exchange_id unico para evitar claves viejas)
INTERCAMBIO_DH = {
    "exchange_id": secrets.token_hex(16),
    "pub_keys": {},      # user -> {dh_pub, firma_dh}
    "confirmaciones": {},  # user -> firma_mutua_b64 (firma sobre exchange_id + ambas claves DH)
    "consultas_confirm": set(),  # usuarios que ya recogieron la confirmacion remota de esta ronda
}
ESPERANDO_RENEGOCIACION = set()  # usuarios que pulsaron 'r' y estan esperando renegociar S
AVISOS_PENDIENTES = {}           # destinatario -> {remitente} (notificacion entregada una vez)


def reiniciar_ronda_dh():
    INTERCAMBIO_DH["exchange_id"] = secrets.token_hex(16)
    INTERCAMBIO_DH["pub_keys"] = {}
    INTERCAMBIO_DH["confirmaciones"] = {}
    INTERCAMBIO_DH["consultas_confirm"] = set()
    ESPERANDO_RENEGOCIACION.clear()
    AVISOS_PENDIENTES.clear()


def derivar_pin(pin: str, sal: bytes) -> bytes:
    """Deriva 32 bytes a partir del PIN y una sal (usa Argon2id o fallback PBKDF2)."""
    if TIENE_ARGON2:
        kdf = Argon2id(
            salt=sal,
            length=32,
            iterations=2,
            lanes=2,
            memory_cost=65536,
        )
        return kdf.derive(pin.encode("utf-8"))
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), sal, 200_000, dklen=32)


def calcular_kl(p_bytes: bytes, r_bytes: bytes) -> bytes:
    """Calcula la clave local KL = HKDF(P || r) de 32 bytes."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"spsi-clave-local-kl",
    ).derive(p_bytes + r_bytes)


def cifrar_aes(clave: bytes, datos: bytes) -> dict:
    nonce = os.urandom(12)
    ct = AESGCM(clave).encrypt(nonce, datos, None)
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def descifrar_aes(clave: bytes, paquete: dict) -> bytes:
    nonce = base64.b64decode(paquete["nonce"])
    ct = base64.b64decode(paquete["ciphertext"])
    return AESGCM(clave).decrypt(nonce, ct, None)


# ==============================================================================
# ROL 1: SERVIDOR
# ==============================================================================
class ServidorHandler(BaseHTTPRequestHandler):
    def _leer_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        cuerpo = self.rfile.read(length).decode("utf-8") if length else "{}"
        return json.loads(cuerpo)

    def _adjuntar_aviso_renegociacion(self, usuario_actual: str, datos: dict):
        if not usuario_actual or usuario_actual not in USUARIOS_PERMITIDOS:
            return
        companeros_esperando = [
            u for u in ESPERANDO_RENEGOCIACION if u != usuario_actual
        ]
        if companeros_esperando:
            espera_str = ", ".join(f"'{u}'" for u in companeros_esperando)
            datos["companero_esperando_renegociacion"] = True
            # Se notifica una vez como aviso explicito y ademas se informa mientras siga esperando
            pendientes = AVISOS_PENDIENTES.get(usuario_actual, set())
            if pendientes:
                pend_str = ", ".join(f"'{u}'" for u in sorted(pendientes))
                datos["aviso_renegociacion"] = (
                    f"{pend_str} quiere revocar el secreto S y esta esperando a que pulses 'r' "
                    f"(mientras tanto no puedes enviar mensajes nuevos, solo leer)."
                )
                AVISOS_PENDIENTES.pop(usuario_actual, None)
            else:
                datos["aviso_renegociacion"] = (
                    f"{espera_str} sigue esperando a que pulses 'r' para revocar el secreto S "
                    f"(envio bloqueado hasta renegociar)."
                )

    def _responder_json(self, codigo: int, datos: dict, usuario_ctx: str = ""):
        if usuario_ctx:
            self._adjuntar_aviso_renegociacion(usuario_ctx, datos)
        payload = json.dumps(datos).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _verificar_token(self, usuario: str) -> bool:
        if usuario not in USUARIOS_PERMITIDOS or usuario not in USUARIOS_REGISTRADOS:
            return False
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        token = auth[7:].strip()
        token_guardado = USUARIOS_REGISTRADOS[usuario].get("token")
        return bool(token_guardado) and hmac.compare_digest(token, token_guardado)

    def do_POST(self):
        datos = self._leer_json()
        usuario = datos.get("user", "")

        if usuario not in USUARIOS_PERMITIDOS:
            self._responder_json(403, {"error": "Usuario no permitido en la sala"})
            return

        # Comprobar si el usuario esta registrado en el servidor
        if self.path == "/status":
            reg = USUARIOS_REGISTRADOS.get(usuario)
            self._responder_json(200, {"registered": bool(reg)})
            return

        # 1. Registro inicial (una vez): impide sobrescribir una cuenta ya registrada
        if self.path == "/register":
            if usuario in USUARIOS_REGISTRADOS:
                self._responder_json(409, {"error": f"El usuario '{usuario}' ya esta registrado"})
                return
            r_bytes = os.urandom(32)
            r_b64 = base64.b64encode(r_bytes).decode("ascii")
            USUARIOS_REGISTRADOS[usuario] = {
                "sal_1": datos["sal_1"],
                "v_hash": datos["v_hash"],
                "dev_pub": datos["dev_pub"],
                "user_pub": datos["user_pub"],
                "r": r_b64,
                "intentos": 0,
                "token": None,
            }
            print(f"[SERVIDOR] '{usuario}' registrado. Valor r generado y claves publicas guardadas.")
            self._responder_json(200, {"ok": True, "r": r_b64})

        # 2. Solicitud de reto para inicio de sesion
        elif self.path == "/challenge":
            reg = USUARIOS_REGISTRADOS.get(usuario)
            if not reg:
                self._responder_json(404, {"error": "Usuario no registrado"})
                return
            if reg["r"] is None:
                self._responder_json(403, {"error": "Cuenta bloqueada: r fue borrado tras 3 fallos"})
                return
            reto_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
            RETOS_ACTIVOS[usuario] = reto_b64
            self._responder_json(200, {"reto": reto_b64, "sal_1": reg["sal_1"]})

        # 3. Inicio de sesion: verifica firma del dispositivo (reto + V), contador (max 3) y V
        elif self.path == "/login":
            reg = USUARIOS_REGISTRADOS.get(usuario)
            reto_b64 = RETOS_ACTIVOS.pop(usuario, None)
            if not reg or not reto_b64:
                self._responder_json(400, {"error": "No hay reto activo para este usuario"})
                return
            if reg["r"] is None:
                self._responder_json(403, {"error": "Cuenta bloqueada: r fue borrado tras 3 fallos"})
                return

            v_recibido_b64 = datos.get("v_hash", "")
            firma_b64 = datos.get("firma", "")

            try:
                dev_pub = ed25519.Ed25519PublicKey.from_public_bytes(
                    base64.b64decode(reg["dev_pub"])
                )
                mensaje_firmado = base64.b64decode(reto_b64) + base64.b64decode(v_recibido_b64)
                dev_pub.verify(base64.b64decode(firma_b64), mensaje_firmado)
            except Exception:
                self._responder_json(401, {"error": "Firma del dispositivo invalida"})
                return

            reg["intentos"] += 1
            if not hmac.compare_digest(v_recibido_b64, reg["v_hash"]):
                restantes = 3 - reg["intentos"]
                if reg["intentos"] >= 3:
                    reg["r"] = None
                    reg["token"] = None
                    print(f"[SERVIDOR] ALERTA: 3 fallos de PIN para '{usuario}'. Valor r BORRADO.")
                    self._responder_json(403, {"error": "3 intentos fallidos. Valor r borrado."})
                else:
                    print(f"[SERVIDOR] PIN incorrecto para '{usuario}'. Intentos restantes: {restantes}")
                    self._responder_json(401, {"error": f"PIN incorrecto. Intentos restantes: {restantes}"})
                return

            reg["intentos"] = 0
            token = secrets.token_hex(24)
            reg["token"] = token
            print(f"[SERVIDOR] Login correcto de '{usuario}'. Token emitido y r devuelto.")
            self._responder_json(200, {"ok": True, "token": token, "r": reg["r"]}, usuario_ctx=usuario)

        # 4a. Reiniciar ronda DH (cuando se detecta desincronizacion de S o se pide renegociar)
        elif self.path == "/dh_reset":
            if not self._verificar_token(usuario):
                self._responder_json(401, {"error": "Token de sesion invalido o ausente"})
                return
            companero_ya_esperaba = any(
                u != usuario for u in ESPERANDO_RENEGOCIACION
            )
            reiniciar_ronda_dh()
            if companero_ya_esperaba:
                print(
                    f"[SERVIDOR] '{usuario}' responde a la renegociacion pendiente. "
                    f"Ronda DH reiniciada: {INTERCAMBIO_DH['exchange_id']}"
                )
            else:
                ESPERANDO_RENEGOCIACION.add(usuario)
                for otro in USUARIOS_PERMITIDOS:
                    if otro != usuario:
                        AVISOS_PENDIENTES.setdefault(otro, set()).add(usuario)
                print(
                    f"[SERVIDOR] Ronda DH reiniciada por '{usuario}' (en espera de revocar S; "
                    f"se notificara al companero). Nuevo exchange_id: {INTERCAMBIO_DH['exchange_id']}"
                )
            self._responder_json(200, {"ok": True, "exchange_id": INTERCAMBIO_DH["exchange_id"]})

        # 4b. Subida de clave publica DH ligada al exchange_id actual
        elif self.path == "/pub_key":
            if not self._verificar_token(usuario):
                self._responder_json(401, {"error": "Token de sesion invalido o ausente"})
                return
            exchange_id = datos.get("exchange_id", "")
            if exchange_id != INTERCAMBIO_DH["exchange_id"]:
                self._responder_json(
                    409,
                    {
                        "error": "exchange_id obsoleto",
                        "exchange_id": INTERCAMBIO_DH["exchange_id"],
                    },
                )
                return
            INTERCAMBIO_DH["pub_keys"][usuario] = datos["pub_key"]
            INTERCAMBIO_DH["confirmaciones"].pop(usuario, None)
            INTERCAMBIO_DH["consultas_confirm"].discard(usuario)
            print(f"[SERVIDOR] Clave publica DH recibida de '{usuario}' (ronda {exchange_id[:8]}...)")
            self._responder_json(200, {"ok": True, "exchange_id": exchange_id})

        # 4c. Confirmacion mutua firmada con ambas claves publicas DH + exchange_id
        elif self.path == "/dh_confirm":
            if not self._verificar_token(usuario):
                self._responder_json(401, {"error": "Token de sesion invalido o ausente"})
                return
            exchange_id = datos.get("exchange_id", "")
            if exchange_id != INTERCAMBIO_DH["exchange_id"]:
                self._responder_json(409, {"error": "exchange_id obsoleto"})
                return
            INTERCAMBIO_DH["confirmaciones"][usuario] = datos["firma_mutua"]
            print(f"[SERVIDOR] Confirmacion mutua DH recibida de '{usuario}' (ronda {exchange_id[:8]}...)")
            self._responder_json(200, {"ok": True}, usuario_ctx=usuario)

        # 5. Envio de mensaje cifrado y firmado (bloqueado si el companero espera renegociar S)
        elif self.path == "/messages":
            if not self._verificar_token(usuario):
                self._responder_json(401, {"error": "Token de sesion invalido o ausente"})
                return
            companeros_esperando = [
                u for u in ESPERANDO_RENEGOCIACION if u != usuario
            ]
            if companeros_esperando:
                espera_str = ", ".join(f"'{u}'" for u in companeros_esperando)
                resp_bloqueo = {
                    "error": (
                        f"No puedes enviar mensajes: {espera_str} esta en espera de revocar "
                        f"el secreto S por uno nuevo. Solo puedes leer hasta que pulses 'r'."
                    ),
                    "companero_esperando_renegociacion": True,
                }
                self._responder_json(409, resp_bloqueo, usuario_ctx=usuario)
                return
            paquete = {"from": usuario, "msg": datos["msg"]}
            MENSAJES.append(paquete)
            print(f"[SERVIDOR] Mensaje cifrado y firmado guardado de '{usuario}'")
            self._responder_json(200, {"ok": True}, usuario_ctx=usuario)

        elif self.path == "/shutdown":
            if not self._verificar_token(usuario):
                self._responder_json(401, {"error": "Token de sesion invalido o ausente"})
                return
            print(f"[SERVIDOR] Solicitud de apagado recibida de '{usuario}'. Deteniendo servicio...")
            self._responder_json(
                200,
                {"ok": True, "mensaje": f"Servidor detenido por orden de '{usuario}'."},
                usuario_ctx=usuario,
            )
            servidor_ref = getattr(self.server, "servidor_ref", None)
            if servidor_ref is not None:
                threading.Thread(target=servidor_ref.shutdown, daemon=True).start()

        else:
            self._responder_json(404, {"error": "Ruta no encontrada"})

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        usuario = params.get("user", [""])[0]

        if not self._verificar_token(usuario):
            self._responder_json(401, {"error": "Token de sesion invalido o ausente"})
            return

        if parsed.path == "/dh_session":
            self._responder_json(200, {"exchange_id": INTERCAMBIO_DH["exchange_id"]}, usuario_ctx=usuario)

        elif parsed.path == "/pub_key":
            objetivo = params.get("target", [""])[0]
            exchange_id = params.get("exchange_id", [""])[0]
            if exchange_id != INTERCAMBIO_DH["exchange_id"]:
                self._responder_json(
                    409,
                    {
                        "error": "exchange_id obsoleto",
                        "exchange_id": INTERCAMBIO_DH["exchange_id"],
                    },
                )
                return
            self._responder_json(
                200,
                {
                    "exchange_id": INTERCAMBIO_DH["exchange_id"],
                    "pub_key": INTERCAMBIO_DH["pub_keys"].get(objetivo),
                },
                usuario_ctx=usuario,
            )

        elif parsed.path == "/dh_confirm":
            objetivo = params.get("target", [""])[0]
            exchange_id = params.get("exchange_id", [""])[0]
            if exchange_id != INTERCAMBIO_DH["exchange_id"]:
                self._responder_json(409, {"error": "exchange_id obsoleto"})
                return
            firma_mutua = INTERCAMBIO_DH["confirmaciones"].get(objetivo)
            if firma_mutua and usuario in INTERCAMBIO_DH["confirmaciones"]:
                INTERCAMBIO_DH["consultas_confirm"].add(usuario)
            self._responder_json(200, {"firma_mutua": firma_mutua}, usuario_ctx=usuario)

            # Si ambos han confirmado y ambos han recogido la confirmacion del otro,
            # limpiar pub_keys y confirmaciones y rotar exchange_id para no dejar restos
            if (
                len(INTERCAMBIO_DH["confirmaciones"]) >= 2
                and len(INTERCAMBIO_DH["consultas_confirm"]) >= 2
            ):
                reiniciar_ronda_dh()
                print(
                    f"[SERVIDOR] Ronda DH completada por ambos. Datos limpios y nuevo exchange_id: "
                    f"{INTERCAMBIO_DH['exchange_id']}"
                )

        elif parsed.path == "/user_pub":
            objetivo = params.get("target", [""])[0]
            reg_obj = USUARIOS_REGISTRADOS.get(objetivo)
            self._responder_json(
                200,
                {"user_pub": reg_obj["user_pub"] if reg_obj else None},
                usuario_ctx=usuario,
            )

        elif parsed.path == "/messages":
            self._responder_json(200, {"messages": MENSAJES}, usuario_ctx=usuario)

        else:
            self._responder_json(404, {"error": "Ruta no encontrada"})

    def log_message(self, format, *args):
        return


def ejecutar_servidor(host: str = "0.0.0.0", port: int = 8000):
    modo_kdf = "Argon2id" if TIENE_ARGON2 else "PBKDF2-HMAC-SHA256 (fallback)"
    print(f"[SERVIDOR] Escuchando en http://{host}:{port} (usuarios: {USUARIOS_PERMITIDOS}, KDF: {modo_kdf})")
    httpd = HTTPServer((host, port), ServidorHandler)
    httpd.servidor_ref = httpd
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        print("[SERVIDOR] Servicio detenido.")


# ==============================================================================
# ROL 2 y 3: CLIENTE (ALICE / BOB)
# ==============================================================================
ESTADO_CLIENTE = {
    "companero_esperando_renegociacion": False,
}


def peticion_json(url: str, data: Optional[dict] = None, token: Optional[str] = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        req = urllib.request.Request(
            url,
            data=json.dumps(data).encode("utf-8"),
            headers=headers,
            method="POST",
        )
    else:
        req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req) as resp:
            respuesta = json.loads(resp.read().decode("utf-8"))
            if isinstance(respuesta, dict):
                if "companero_esperando_renegociacion" in respuesta:
                    ESTADO_CLIENTE["companero_esperando_renegociacion"] = bool(
                        respuesta["companero_esperando_renegociacion"]
                    )
                elif any(
                    k in respuesta
                    for k in ("messages", "exchange_id", "pub_key", "firma_mutua", "ok")
                ):
                    ESTADO_CLIENTE["companero_esperando_renegociacion"] = False
                if respuesta.get("aviso_renegociacion"):
                    print(f"\n[AVISO SERVIDOR] {respuesta['aviso_renegociacion']}")
            return respuesta
    except urllib.error.HTTPError as e:
        detalle = e.read().decode("utf-8")
        try:
            err_json = json.loads(detalle)
            if isinstance(err_json, dict):
                if err_json.get("companero_esperando_renegociacion"):
                    ESTADO_CLIENTE["companero_esperando_renegociacion"] = True
                if err_json.get("aviso_renegociacion"):
                    print(f"\n[AVISO SERVIDOR] {err_json['aviso_renegociacion']}")
        except Exception:
            pass
        raise RuntimeError(f"Error HTTP {e.code}: {detalle}") from e


def obtener_o_crear_clave_hardware(usuario: str) -> ed25519.Ed25519PrivateKey:
    """Simula el almacen seguro del hardware guardando la clave del dispositivo en local."""
    ruta_hw = f".hw_device_{usuario}.key"
    if os.path.exists(ruta_hw):
        with open(ruta_hw, "rb") as f:
            return ed25519.Ed25519PrivateKey.from_private_bytes(f.read())
    dev_priv = ed25519.Ed25519PrivateKey.generate()
    with open(ruta_hw, "wb") as f:
        f.write(
            dev_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    return dev_priv


def construir_payload_firma_dh_individual(
    emisor: str, receptor: str, exchange_id: str, dh_pub_raw: bytes
) -> bytes:
    """Firma individual de la clave publica DH atada al exchange_id de la ronda."""
    return (
        f"{emisor}->{receptor}|dh|{exchange_id}|".encode("utf-8") + dh_pub_raw
    )


def construir_payload_firma_dh_mutua(
    emisor: str,
    receptor: str,
    exchange_id: str,
    dh_pub_emisor_raw: bytes,
    dh_pub_receptor_raw: bytes,
) -> bytes:
    """Firma mutua que vincula exchange_id + ambas claves publicas DH (evita desincronizacion)."""
    return (
        f"{emisor}<->{receptor}|dh-confirm|{exchange_id}|".encode("utf-8")
        + dh_pub_emisor_raw
        + dh_pub_receptor_raw
    )


def construir_payload_firma_mensaje(
    remitente: str, destinatario: str, nonce_b64: str, ciphertext_b64: str
) -> bytes:
    """Datos exactos que firma user_priv para autenticar origen, destino y mensaje cifrado."""
    return (
        f"{remitente}->{destinatario}|".encode("utf-8")
        + base64.b64decode(nonce_b64)
        + base64.b64decode(ciphertext_b64)
    )


def guardar_boveda(ruta_local: str, boveda: dict, kl: bytes, datos_descifrados: dict):
    boveda["datos_cifrados"] = cifrar_aes(
        kl, json.dumps(datos_descifrados).encode("utf-8")
    )
    with open(ruta_local, "w", encoding="utf-8") as f:
        json.dump(boveda, f, indent=2)


def negociar_secreto_s(
    usuario: str,
    companero: str,
    url_servidor: str,
    token: str,
    user_priv_obj: ed25519.Ed25519PrivateKey,
    peer_user_pub_obj: ed25519.Ed25519PublicKey,
) -> bytes:
    """Ejecuta el intercambio X25519 atado a exchange_id y con firma mutua de ambas claves."""
    while True:
        res_sesion = peticion_json(
            f"{url_servidor}/dh_session?user={urllib.parse.quote(usuario)}",
            token=token,
        )
        exchange_id = res_sesion["exchange_id"]
        print(f"[{usuario}] Iniciando intercambio DH en ronda '{exchange_id[:8]}...'")

        priv_dh = x25519.X25519PrivateKey.generate()
        pub_dh_raw = priv_dh.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        firma_dh = user_priv_obj.sign(
            construir_payload_firma_dh_individual(usuario, companero, exchange_id, pub_dh_raw)
        )
        paquete_dh = {
            "dh_pub": base64.b64encode(pub_dh_raw).decode("ascii"),
            "firma_dh": base64.b64encode(firma_dh).decode("ascii"),
        }

        try:
            peticion_json(
                f"{url_servidor}/pub_key",
                {"user": usuario, "exchange_id": exchange_id, "pub_key": paquete_dh},
                token=token,
            )
        except RuntimeError as e:
            if "409" in str(e):
                print(f"[{usuario}] La ronda DH cambio mientras subia clave. Reintentando...")
                continue
            raise

        print(f"[{usuario}] Clave publica DH firmada (ronda {exchange_id[:8]}...) enviada.")

        # 1. Esperar clave publica DH del companero en esta misma ronda (exchange_id)
        paquete_remoto_dh = None
        ronda_cambiada = False
        while not paquete_remoto_dh:
            try:
                res_pub = peticion_json(
                    f"{url_servidor}/pub_key?user={urllib.parse.quote(usuario)}"
                    f"&target={urllib.parse.quote(companero)}"
                    f"&exchange_id={urllib.parse.quote(exchange_id)}",
                    token=token,
                )
                paquete_remoto_dh = res_pub.get("pub_key")
                if not paquete_remoto_dh:
                    input(
                        f"[{usuario}] '{companero}' aun no subio su clave DH para la ronda "
                        f"{exchange_id[:8]}... (si '{companero}' ya tiene S, pidele que pulse 'r'). "
                        f"Pulsa Enter para reintentar..."
                    )
            except RuntimeError as e:
                if "409" in str(e):
                    print(f"[{usuario}] '{companero}' inicio una nueva ronda DH. Sincronizando...")
                    ronda_cambiada = True
                    break
                raise

        if ronda_cambiada:
            continue

        pub_remota_raw = base64.b64decode(paquete_remoto_dh["dh_pub"])
        firma_remota_dh = base64.b64decode(paquete_remoto_dh["firma_dh"])
        try:
            peer_user_pub_obj.verify(
                firma_remota_dh,
                construir_payload_firma_dh_individual(
                    companero, usuario, exchange_id, pub_remota_raw
                ),
            )
        except InvalidSignature:
            print(
                f"[{usuario}] Firma DH remota invalida o de una ronda anterior. "
                "Reiniciando ronda DH (/dh_reset) y reintentando..."
            )
            peticion_json(f"{url_servidor}/dh_reset", {"user": usuario}, token=token)
            continue

        # 2. Enviar confirmacion mutua firmando (exchange_id + dh_pub_propia + dh_pub_remota)
        firma_mutua = user_priv_obj.sign(
            construir_payload_firma_dh_mutua(
                usuario, companero, exchange_id, pub_dh_raw, pub_remota_raw
            )
        )
        try:
            peticion_json(
                f"{url_servidor}/dh_confirm",
                {
                    "user": usuario,
                    "exchange_id": exchange_id,
                    "firma_mutua": base64.b64encode(firma_mutua).decode("ascii"),
                },
                token=token,
            )
        except RuntimeError as e:
            if "409" in str(e):
                continue
            raise

        # 3. Verificar confirmacion mutua del companero antes de dar por valido S
        firma_mutua_remota_b64 = None
        while not firma_mutua_remota_b64:
            try:
                res_conf = peticion_json(
                    f"{url_servidor}/dh_confirm?user={urllib.parse.quote(usuario)}"
                    f"&target={urllib.parse.quote(companero)}"
                    f"&exchange_id={urllib.parse.quote(exchange_id)}",
                    token=token,
                )
                firma_mutua_remota_b64 = res_conf.get("firma_mutua")
                if not firma_mutua_remota_b64:
                    input(
                        f"[{usuario}] Esperando confirmacion mutua de '{companero}' "
                        f"(que ambos tienen las mismas claves DH). Pulsa Enter..."
                    )
            except RuntimeError as e:
                if "409" in str(e):
                    ronda_cambiada = True
                    break
                raise

        if ronda_cambiada:
            continue

        try:
            peer_user_pub_obj.verify(
                base64.b64decode(firma_mutua_remota_b64),
                construir_payload_firma_dh_mutua(
                    companero, usuario, exchange_id, pub_remota_raw, pub_dh_raw
                ),
            )
        except InvalidSignature:
            print(
                f"[{usuario}] Confirmacion mutua de '{companero}' desincronizada con la clave DH actual. "
                "Reiniciando ronda DH (/dh_reset) y reintentando..."
            )
            peticion_json(f"{url_servidor}/dh_reset", {"user": usuario}, token=token)
            continue

        pub_remota = x25519.X25519PublicKey.from_public_bytes(pub_remota_raw)
        clave_dh = priv_dh.exchange(pub_remota)
        secreto_s_bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"spsi-secreto-compartido-chat-s",
        ).derive(clave_dh)

        ESTADO_CLIENTE["companero_esperando_renegociacion"] = False
        print(f"[{usuario}] Confirmacion mutua OK. Secreto S sincronizado: {secreto_s_bytes.hex()[:16]}...")
        return secreto_s_bytes


def limpiar_terminal():
    """Limpia la terminal ejecutando 'clear' (o 'cls' en Windows)."""
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "cls"], check=False)
    else:
        subprocess.run(["clear"], check=False)


def ejecutar_cliente(usuario: str, companero: str, url_servidor: str):
    ruta_local = f"vault_{usuario}.json"
    dev_priv = obtener_o_crear_clave_hardware(usuario)
    dev_pub_b64 = base64.b64encode(
        dev_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    # --- COMPROBACION DE REGISTRO EN SERVIDOR ---
    res_estado = peticion_json(f"{url_servidor}/status", {"user": usuario})
    esta_registrado = bool(res_estado.get("registered"))

    # --- FASE A: REGISTRO INICIAL (si no esta registrado en el servidor) ---
    if not esta_registrado:
        print(f"[{usuario}] Usuario no registrado en el servidor: registro inicial.")
        pin = input(f"[{usuario}] Elige tu PIN de seguridad: ").strip()
        sal_1 = os.urandom(16)
        sal_2 = os.urandom(16)

        v_bytes = derivar_pin(pin, sal_1)
        p_bytes = derivar_pin(pin, sal_2)

        user_priv_obj = ed25519.Ed25519PrivateKey.generate()
        user_priv_raw = user_priv_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        user_pub_b64 = base64.b64encode(
            user_priv_obj.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")

        res_reg = peticion_json(
            f"{url_servidor}/register",
            {
                "user": usuario,
                "sal_1": base64.b64encode(sal_1).decode("ascii"),
                "v_hash": base64.b64encode(v_bytes).decode("ascii"),
                "dev_pub": dev_pub_b64,
                "user_pub": user_pub_b64,
            },
        )
        r_bytes = base64.b64decode(res_reg["r"])
        kl = calcular_kl(p_bytes, r_bytes)

        datos_sensibles = json.dumps(
            {
                "user_priv": base64.b64encode(user_priv_raw).decode("ascii"),
                "S": None,
                "peer_user_pub": None,
            }
        ).encode("utf-8")

        boveda = {
            "sal_2": base64.b64encode(sal_2).decode("ascii"),
            "datos_cifrados": cifrar_aes(kl, datos_sensibles),
        }
        with open(ruta_local, "w", encoding="utf-8") as f:
            json.dump(boveda, f, indent=2)
        print(f"[{usuario}] Boveda local cifrada con KL y guardada en '{ruta_local}'.")

    # --- FASE B: INICIO DE SESION ---
    with open(ruta_local, "r", encoding="utf-8") as f:
        boveda = json.load(f)
    sal_2 = base64.b64decode(boveda["sal_2"])

    token = None
    datos_descifrados = None
    kl = None
    while not token:
        res_reto = peticion_json(f"{url_servidor}/challenge", {"user": usuario})
        reto_bytes = base64.b64decode(res_reto["reto"])
        sal_1 = base64.b64decode(res_reto["sal_1"])

        pin_login = input(f"[{usuario}] Introduce tu PIN para iniciar sesion: ").strip()
        v_bytes = derivar_pin(pin_login, sal_1)
        p_bytes = derivar_pin(pin_login, sal_2)

        firma = dev_priv.sign(reto_bytes + v_bytes)
        try:
            res_login = peticion_json(
                f"{url_servidor}/login",
                {
                    "user": usuario,
                    "v_hash": base64.b64encode(v_bytes).decode("ascii"),
                    "firma": base64.b64encode(firma).decode("ascii"),
                },
            )
            token = res_login["token"]
            r_bytes = base64.b64decode(res_login["r"])
            kl = calcular_kl(p_bytes, r_bytes)
            datos_descifrados = json.loads(
                descifrar_aes(kl, boveda["datos_cifrados"]).decode("utf-8")
            )
            print(f"[{usuario}] Sesion iniciada y secretos locales descifrados en memoria.")
        except RuntimeError as err:
            print(f"[{usuario}] {err}")
            if "borrado" in str(err).lower() or "bloqueada" in str(err).lower():
                return

    user_priv_obj = ed25519.Ed25519PrivateKey.from_private_bytes(
        base64.b64decode(datos_descifrados["user_priv"])
    )
    user_pub_propia_obj = user_priv_obj.public_key()

    # Obtener y fijar (TOFU) la clave publica de identidad (user_pub) del companero
    peer_user_pub_b64 = datos_descifrados.get("peer_user_pub")
    while not peer_user_pub_b64:
        res_upub = peticion_json(
            f"{url_servidor}/user_pub?user={urllib.parse.quote(usuario)}&target={urllib.parse.quote(companero)}",
            token=token,
        )
        peer_user_pub_b64 = res_upub.get("user_pub")
        if not peer_user_pub_b64:
            input(f"[{usuario}] '{companero}' aun no se ha registrado. Pulsa Enter para reintentar...")

    peer_user_pub_obj = ed25519.Ed25519PublicKey.from_public_bytes(
        base64.b64decode(peer_user_pub_b64)
    )
    if not datos_descifrados.get("peer_user_pub"):
        datos_descifrados["peer_user_pub"] = peer_user_pub_b64
        guardar_boveda(ruta_local, boveda, kl, datos_descifrados)

    # --- FASE C: RECUPERAR S O NEGOCIAR DH CON CONFIRMACION MUTUA ---
    if datos_descifrados.get("S"):
        secreto_s_bytes = base64.b64decode(datos_descifrados["S"])
        print(f"[{usuario}] Secreto compartido S recuperado de la boveda local: {secreto_s_bytes.hex()[:16]}...")
    else:
        secreto_s_bytes = negociar_secreto_s(
            usuario, companero, url_servidor, token, user_priv_obj, peer_user_pub_obj
        )
        datos_descifrados["S"] = base64.b64encode(secreto_s_bytes).decode("ascii")
        guardar_boveda(ruta_local, boveda, kl, datos_descifrados)

    # --- FASE D: CHAT CIFRADO CON S, FIRMADO CON user_priv Y RENEGOCIACION ---
    while True:
        if ESTADO_CLIENTE["companero_esperando_renegociacion"]:
            prompt_menu = (
                f"[{usuario}] (l)eer / (r)enegociar S [envio bloqueado: '{companero}' espera revocar S] / (a)pagar servidor / (s)alir: "
            )
        else:
            prompt_menu = f"[{usuario}] (e)nviar / (l)eer / (r)enegociar S / (a)pagar servidor / (s)alir: "

        accion = input(prompt_menu).strip().lower()
        limpiar_terminal()
        if accion == "e":
            if ESTADO_CLIENTE["companero_esperando_renegociacion"]:
                print(
                    f"[{usuario}] Envio bloqueado: '{companero}' esta esperando a que pulses 'r' "
                    "para revocar el secreto S. Ahora mismo solo puedes leer ('l') o renegociar ('r')."
                )
                continue

            texto = input("Mensaje: ")
            paquete = cifrar_aes(secreto_s_bytes, texto.encode("utf-8"))
            payload_firma = construir_payload_firma_mensaje(
                usuario, companero, paquete["nonce"], paquete["ciphertext"]
            )
            firma_msg = user_priv_obj.sign(payload_firma)
            paquete["to"] = companero
            paquete["firma"] = base64.b64encode(firma_msg).decode("ascii")

            try:
                peticion_json(
                    f"{url_servidor}/messages",
                    {"user": usuario, "msg": paquete},
                    token=token,
                )
                print("Enviado cifrado y firmado con user_priv.")
            except RuntimeError as err:
                print(f"[{usuario}] {err}")

        elif accion == "l":
            res_msgs = peticion_json(
                f"{url_servidor}/messages?user={urllib.parse.quote(usuario)}",
                token=token,
            )
            hubo_ilegibles = False
            for item in res_msgs.get("messages", []):
                remitente = item["from"]
                paquete = item["msg"]
                destinatario = paquete.get("to", "")
                firma_b64 = paquete.get("firma")
                if not firma_b64:
                    print(f"  [ALERTA] Mensaje de '{remitente}' sin firma. Descartado.")
                    continue

                clave_verificacion = (
                    user_pub_propia_obj if remitente == usuario else peer_user_pub_obj
                )
                payload_firma = construir_payload_firma_mensaje(
                    remitente, destinatario, paquete["nonce"], paquete["ciphertext"]
                )
                try:
                    clave_verificacion.verify(base64.b64decode(firma_b64), payload_firma)
                except Exception:
                    print(f"  [ALERTA] Firma invalida en mensaje de '{remitente}'. Posible manipulacion.")
                    continue

                try:
                    claro = descifrar_aes(secreto_s_bytes, paquete).decode("utf-8")
                    print(f"  [{remitente} -> {destinatario}] (firma OK): {claro}")
                except InvalidTag:
                    hubo_ilegibles = True
                    print(
                        f"  [{remitente} -> {destinatario}] (firma OK): "
                        "<mensaje de sesion anterior descartado al revocar S>"
                    )

            if hubo_ilegibles:
                print(
                    f"[{usuario}] Hay mensajes cifrados con una clave S anterior; "
                    "se descartaron por diseno al renegociar."
                )

        elif accion == "r":
            print(f"[{usuario}] Reiniciando clave compartida S y ronda DH en el servidor...")
            peticion_json(f"{url_servidor}/dh_reset", {"user": usuario}, token=token)
            datos_descifrados["S"] = None
            guardar_boveda(ruta_local, boveda, kl, datos_descifrados)
            secreto_s_bytes = negociar_secreto_s(
                usuario, companero, url_servidor, token, user_priv_obj, peer_user_pub_obj
            )
            datos_descifrados["S"] = base64.b64encode(secreto_s_bytes).decode("ascii")
            guardar_boveda(ruta_local, boveda, kl, datos_descifrados)

        elif accion == "a":
            confirmar = input(
                f"[{usuario}] Confirmas apagar el servidor y cortar el servicio para todos? (s/n): "
            ).strip().lower()
            if confirmar == "s":
                try:
                    res_shut = peticion_json(
                        f"{url_servidor}/shutdown",
                        {"user": usuario},
                        token=token,
                    )
                    print(f"[{usuario}] {res_shut.get('mensaje', 'Servidor apagado.')}")
                except Exception as err:
                    print(f"[{usuario}] Servidor detenido ({err}).")
                break

        elif accion == "s":
            break


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso:")
        print("  python3 sim_chat.py server")
        print("  python3 sim_chat.py alice bob http://127.0.0.1:8000")
        print("  python3 sim_chat.py bob alice http://127.0.0.1:8000")
        sys.exit(1)

    if sys.argv[1] == "server":
        ejecutar_servidor()
    else:
        if len(sys.argv) < 4:
            print("Faltan argumentos. Ejemplo: python3 sim_chat.py alice bob http://26.x.x.x:8000")
            sys.exit(1)
        ejecutar_cliente(sys.argv[1], sys.argv[2], sys.argv[3])
