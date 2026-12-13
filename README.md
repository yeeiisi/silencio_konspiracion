# Mensajería cifrada E2EE con PIN de doble uso y firma de dispositivo

Prototipo de chat cifrado de extremo a extremo para dos usuarios (por defecto `alice` y `bob`) que se comunican a través de un servidor intermediario. Está escrito en Python en un único archivo, [`silence.py`](silence.py), que actúa como servidor o como cliente según cómo se lance.

El servidor transporta y guarda los mensajes, pero solo ve texto cifrado: el secreto con el que se cifra la conversación se acuerda entre los dos clientes y nunca sale de ellos.

## Índice

1. [Requisitos](#requisitos)
2. [Puesta en marcha](#puesta-en-marcha)
3. [Menú del cliente](#menú-del-cliente)
4. [Cómo funciona](#cómo-funciona)
5. [API del servidor](#api-del-servidor)
6. [Modelo de seguridad y limitaciones](#modelo-de-seguridad-y-limitaciones)
7. [Volver a empezar desde cero](#volver-a-empezar-desde-cero)

---

## Requisitos

- Python 3.10 o superior.
- La biblioteca `cryptography`:

  ```bash
  pip install cryptography
  ```

  Con `cryptography` 44 o posterior, el PIN se deriva con **Argon2id**. En versiones anteriores, el programa usa **PBKDF2-HMAC-SHA256** (200 000 iteraciones) como respaldo. El servidor indica al arrancar cuál de los dos está usando.

> En Windows el intérprete suele llamarse `python`; en Linux y macOS, `python3`. Los ejemplos usan `python`.

---

## Puesta en marcha

Hacen falta tres terminales: una para el servidor y una para cada usuario.

### En un solo equipo

```bash
# Terminal 1: servidor (escucha en 0.0.0.0:8000)
python silence.py server

# Terminal 2: Alice, que habla con Bob
python silence.py alice bob http://127.0.0.1:8000

# Terminal 3: Bob, que habla con Alice
python silence.py bob alice http://127.0.0.1:8000
```

El formato del cliente es `python silence.py <mi_usuario> <companero> <url_servidor>`.

### En varios equipos con Radmin VPN

1. Todos los equipos se unen a la misma red de Radmin VPN.
2. El equipo del servidor ejecuta `python silence.py server`. Al escuchar en `0.0.0.0`, acepta conexiones por la interfaz de Radmin (direcciones `26.x.x.x`). Puede que el cortafuegos pida permiso para el puerto 8000.
3. Cada cliente usa la IP de Radmin del servidor:

   ```bash
   python silence.py alice bob http://26.x.x.x:8000
   ```

### Usuarios permitidos

El servidor solo acepta los nombres de `USUARIOS_PERMITIDOS` (al principio de `silence.py`):

```python
USUARIOS_PERMITIDOS = {"alice", "bob"}
```

Cualquier otro nombre recibe `403 Usuario no permitido en la sala`. Para usar otros nombres, cambia esa línea antes de arrancar el servidor.

### Primer uso, paso a paso

1. **Registro.** Cada cliente pregunta al servidor si su usuario existe. Si no, pide elegir un PIN y crea sus claves y su bóveda cifrada (`vault_<usuario>.json`).
2. **Inicio de sesión.** Justo después pide el PIN para entrar. Hay **3 intentos**: al tercer fallo la cuenta queda bloqueada para siempre (ver [Inicio de sesión](#2-inicio-de-sesión)).
3. **Acuerdo del secreto `S`.** La primera vez, los dos clientes tienen que estar conectados a la vez para acordar el secreto del chat. Si uno llega antes, verá `... aun no subio su clave DH ... Pulsa Enter para reintentar`: basta con pulsar Enter cuando el otro haya entrado.
4. **Chat.** Aparece el menú. En sesiones posteriores, el secreto `S` se recupera de la bóveda y se entra directamente al menú después del PIN.

---

## Menú del cliente

```
[alice] (e)nviar / (l)eer / (r)enegociar S / (a)pagar servidor / (s)alir:
```

| Opción | Qué hace |
|---|---|
| `e` | Pide un mensaje, lo cifra con `S`, lo firma con la clave de identidad y lo envía. Se bloquea si el compañero está esperando para renegociar `S`. |
| `l` | Descarga todos los mensajes, comprueba la firma de cada uno y los descifra. Los cifrados con un `S` anterior aparecen como `<mensaje de sesion anterior descartado al revocar S>`. |
| `r` | Revoca el `S` actual y acuerda uno nuevo con el compañero. **Los dos usuarios tienen que pulsar `r`**. Los mensajes antiguos dejan de poder leerse. |
| `a` | Parada de emergencia: tras confirmar, apaga el servidor para todos. Ver [Parada de emergencia](#7-parada-de-emergencia). |
| `s` | Cierra el cliente. Las claves se quedan cifradas en la bóveda. |

Después de cada elección **se limpia la terminal** (`cls` en Windows, `clear` en el resto), de modo que solo queda a la vista el resultado de la última acción.

---

## Cómo funciona

### Claves y dónde se guardan

| Elemento | Qué es | Dónde está |
|---|---|---|
| `dev_priv` / `dev_pub` | Clave Ed25519 **del dispositivo**. Firma el reto del inicio de sesión. Simula una clave guardada en el hardware seguro del equipo. | `.hw_device_<usuario>.key` (cliente, sin cifrar: es una simulación) / servidor |
| PIN | Lo que sabe el usuario. Nunca se guarda ni se envía. | Solo en la cabeza del usuario |
| `V = Argon2id(PIN, sal_1)` | Verificador del PIN. | Servidor |
| `P = Argon2id(PIN, sal_2)` | Mitad local de la clave de la bóveda. Nunca sale del cliente. | Solo en RAM del cliente |
| `r` | 32 bytes aleatorios generados por el servidor. Otra mitad de la clave de la bóveda. | Servidor (RAM) |
| `KL = HKDF(P ‖ r)` | Clave que cifra la bóveda. | Solo en RAM del cliente |
| `user_priv` / `user_pub` | Clave Ed25519 **de identidad**. Firma las claves DH y los mensajes. | Bóveda cifrada / servidor |
| `peer_user_pub` | Clave de identidad del compañero, fijada la primera vez que se obtiene. | Bóveda cifrada |
| `S` | Secreto compartido del chat (32 bytes). Cifra los mensajes con AES-256-GCM. | Bóveda cifrada |

La **bóveda** (`vault_<usuario>.json`) contiene `sal_2` en claro y, cifrados con AES-256-GCM bajo `KL`, `user_priv`, `S` y `peer_user_pub`. Sin el PIN **y** sin el `r` del servidor no se puede abrir.

Todo el estado del servidor (registros, `r`, retos, tokens, claves públicas y mensajes) vive en memoria RAM y se pierde al cerrarlo.

### 1. Registro

Se ejecuta cuando `POST /status` indica que el usuario no existe en el servidor.

1. El usuario elige un PIN.
2. El cliente genera `sal_1` y `sal_2` (16 bytes cada una) y calcula `V` y `P`.
3. Genera su clave de identidad `user_priv` / `user_pub`.
4. Envía a `POST /register`: `sal_1`, `V`, `dev_pub` y `user_pub`. El servidor rechaza con `409` cualquier intento de registrar un usuario que ya existe, así que nadie puede sobrescribir una cuenta.
5. El servidor genera `r`, lo guarda y lo devuelve.
6. El cliente calcula `KL = HKDF(P ‖ r)` y guarda la bóveda cifrada.

**Por qué dos sales:** con `sal_1 ≠ sal_2`, el servidor conoce `V` y `r` pero no `P`, así que no puede reconstruir `KL` por sí solo. Para obtener `P`, alguien que robara los datos del servidor tendría que probar PINs uno a uno contra `V`, cada uno con el coste de Argon2id, y aun así necesitaría también la bóveda del dispositivo.

### 2. Inicio de sesión

```mermaid
sequenceDiagram
    participant C as Cliente
    participant S as Servidor
    C->>S: POST /challenge
    S-->>C: reto (32 bytes, un solo uso) + sal_1
    Note over C: El usuario escribe el PIN<br/>V = Argon2id(PIN, sal_1)<br/>P = Argon2id(PIN, sal_2)
    C->>S: POST /login: V + firma de (reto ‖ V) con dev_priv
    Note over S: 1. Verifica la firma con dev_pub<br/>2. intentos + 1<br/>3. Compara V en tiempo constante
    alt PIN correcto
        S-->>C: token de sesión + r (intentos = 0)
        Note over C: KL = HKDF(P ‖ r)<br/>Descifra la bóveda en RAM
    else PIN incorrecto
        S-->>C: 401, intentos restantes
    else Tercer fallo
        Note over S: Borra r: la cuenta queda bloqueada
        S-->>C: 403
    end
```

- El **PIN se usa dos veces**: para demostrar quién eres al servidor (`V`) y para abrir la bóveda (`P`).
- La **firma del dispositivo** prueba que la petición viene del equipo registrado. Una firma inválida se rechaza sin contar como intento, así que nadie puede agotar los intentos de otro usuario sin tener su dispositivo.
- Al **tercer fallo**, el servidor borra `r`. Sin `r` no se puede calcular `KL`, así que la bóveda de ese dispositivo queda inservible para siempre.

### 3. Acuerdo del secreto `S`

Después de iniciar sesión, el cliente obtiene la `user_pub` del compañero (la primera vez se pide al servidor y se fija en la bóveda). Si la bóveda ya tiene `S`, se usa directamente. Si no, se negocia:

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Servidor
    participant B as Bob
    A->>S: GET /dh_session
    S-->>A: exchange_id de la ronda actual
    Note over A,B: Cada uno genera una clave X25519 efímera y firma<br/>"emisor->receptor|dh|exchange_id|" + dh_pub con user_priv
    A->>S: POST /pub_key (dh_pub + firma)
    B->>S: POST /pub_key (dh_pub + firma)
    S-->>A: dh_pub de Bob
    S-->>B: dh_pub de Alice
    Note over A,B: Cada uno verifica la firma del otro y firma<br/>"emisor<->receptor|dh-confirm|exchange_id|" + ambas dh_pub
    A->>S: POST /dh_confirm
    B->>S: POST /dh_confirm
    S-->>A: confirmación de Bob
    S-->>B: confirmación de Alice
    Note over A,B: Verifican la confirmación y calculan<br/>S = HKDF(X25519(priv_dh, dh_pub_remota))
    Note over S: Cuando los dos han recogido la confirmación del otro,<br/>borra los datos de la ronda y crea un exchange_id nuevo
```

- **`exchange_id`** ata cada clave DH a una ronda concreta. Si la ronda cambia a mitad de negociación, el servidor responde `409` y el cliente se sincroniza con la ronda nueva.
- **Firma individual:** prueba que la clave DH la generó el compañero, con su `user_priv`.
- **Confirmación mutua:** prueba que los dos han usado el mismo par de claves DH antes de aceptar `S`.
- **Recuperación automática:** si una firma no cuadra, por ejemplo porque quedan datos de una negociación interrumpida, el cliente reinicia la ronda (`/dh_reset`) y vuelve a empezar en lugar de cerrarse.
- `S` se guarda en la bóveda y se reutiliza en las sesiones siguientes, así que el historial sigue siendo legible al reiniciar los clientes.

### 4. Envío y lectura de mensajes

**Al enviar:**

1. Se cifra el texto con **AES-256-GCM** usando `S` y un `nonce` aleatorio de 12 bytes. El `nonce` no es secreto y viaja con el mensaje.
2. Se firma `remitente->destinatario|` + `nonce` + `ciphertext` con `user_priv`.
3. Se envía `{nonce, ciphertext, to, firma}`. El servidor añade `from` según el token de sesión.

**Al leer**, para cada mensaje:

1. Se verifica la firma con la `user_pub` del remitente. Si falla, se muestra `[ALERTA] Firma invalida ... Posible manipulacion` y se descarta.
2. Se descifra con `S`. Si el mensaje se cifró con un `S` anterior, se muestra como descartado.

La firma impide que el servidor cambie el remitente o haga pasar un mensaje de Alice por uno de Bob, algo que AES-GCM solo no evita porque los dos comparten `S`.

### 5. Renegociación de `S`

Al pulsar `r`:

1. El cliente llama a `POST /dh_reset`. El servidor abre una ronda nueva y apunta al usuario como "en espera de revocar `S`".
2. El cliente **borra `S` de su bóveda** y negocia uno nuevo (apartado 3).
3. El compañero recibe un aviso en su siguiente petición:

   ```
   [AVISO SERVIDOR] 'alice' quiere revocar el secreto S y esta esperando a que pulses 'r' ...
   ```

   Mientras tanto **no puede enviar mensajes**: el servidor responde `409` y el menú oculta la opción `e`. Sí puede leer.
4. Cuando el compañero pulsa `r`, su `/dh_reset` cuenta como respuesta (no genera un aviso nuevo), los dos negocian y obtienen el mismo `S` nuevo.

**Descarte intencionado:** cada cliente guarda solo el `S` actual. Tras renegociar, los mensajes anteriores no se pueden volver a leer, ni siquiera por sus autores. Así, un `S` comprometido deja de servir para los mensajes posteriores y no queda historial que recuperar. Junto con el borrado de la terminal, evita que los mensajes antiguos sigan a la vista.

### 6. Recuperación tras un corte

Si un cliente se cierra a mitad de una negociación, puede ocurrir que el compañero sí haya guardado `S` y él no. Al volver a entrar, el cliente sin `S` empieza a negociar, pero el compañero no lo hará por su cuenta porque ya tiene `S`. Hay dos casos:

- **Quedan datos de la negociación interrumpida en el servidor:** el cliente detecta que la confirmación del compañero no cuadra, reinicia la ronda y queda esperando. El servidor avisa al compañero para que pulse `r`.
- **La ronda ya se había cerrado:** el cliente queda esperando con el mensaje `... (si '<compañero>' ya tiene S, pidele que pulse 'r')`. En este caso el servidor no envía aviso, así que hay que pedírselo al compañero por otro medio.

En cuanto el compañero pulsa `r`, los dos vuelven a tener el mismo `S`.

### 7. Parada de emergencia

La opción `a`, tras confirmar con `s`, envía `POST /shutdown` y el servidor se detiene. Como todo su estado está en RAM, al apagarse se pierden:

- los valores `r` de todos los usuarios, así que **ninguna bóveda se puede volver a abrir**, aunque alguien tenga el dispositivo y el PIN;
- todos los mensajes cifrados y las claves públicas.

En la práctica equivale a un borrado criptográfico de todo el sistema. Al arrancar un servidor nuevo, los clientes detectan que no están registrados y vuelven al registro, que sobrescribe la bóveda antigua.

El otro cliente no recibe aviso: su siguiente acción falla porque el servidor ya no responde y el programa termina con un error de conexión.

---

## API del servidor

Todas las peticiones llevan el campo `user`, que debe estar en `USUARIOS_PERMITIDOS`. Las marcadas con *token* exigen la cabecera `Authorization: Bearer <token>` obtenida en `/login`.

| Método y ruta | Token | Función |
|---|---|---|
| `POST /status` | No | Indica si el usuario está registrado. |
| `POST /register` | No | Registro inicial. `409` si el usuario ya existe. Devuelve `r`. |
| `POST /challenge` | No | Devuelve un reto de un solo uso y `sal_1`. `403` si la cuenta está bloqueada. |
| `POST /login` | No | Verifica la firma del dispositivo y `V`. Devuelve token y `r`. |
| `GET /user_pub` | Sí | Clave de identidad (`user_pub`) del compañero. |
| `GET /dh_session` | Sí | `exchange_id` de la ronda DH actual. |
| `POST /pub_key` | Sí | Publica la clave DH firmada para la ronda indicada. |
| `GET /pub_key` | Sí | Clave DH del compañero en la ronda indicada. |
| `POST /dh_confirm` | Sí | Publica la confirmación mutua. |
| `GET /dh_confirm` | Sí | Confirmación mutua del compañero. |
| `POST /dh_reset` | Sí | Abre una ronda DH nueva y, si procede, avisa al compañero. |
| `POST /messages` | Sí | Guarda un mensaje cifrado y firmado. `409` si el compañero espera renegociar. |
| `GET /messages` | Sí | Devuelve todos los mensajes guardados. |
| `POST /shutdown` | Sí | Detiene el servidor. |

---

## Modelo de seguridad y limitaciones

### Qué protege

- **Frente al servidor:** no puede leer los mensajes, porque nunca conoce `S`.
- **Frente al robo del dispositivo:** la bóveda no se abre sin el PIN y sin el `r` del servidor, y el servidor solo permite 3 intentos de PIN. Al tercero borra `r` y la bóveda queda inservible.
- **Frente a filtraciones de la base de datos del servidor:** solo contiene verificadores, valores `r`, claves públicas y mensajes cifrados. Para leer algo haría falta además el dispositivo.
- **Frente a modificaciones de mensajes:** AES-GCM detecta cambios en el contenido y la firma Ed25519 detecta cambios de remitente o destinatario.
- **Frente a repeticiones del inicio de sesión:** cada reto es de un solo uso.

### Supuestos de diseño (decisiones intencionadas)

- **El servidor es de confianza.** La `user_pub` del compañero se obtiene del servidor la primera vez y se fija en la bóveda (*trust on first use*). Un servidor malicioso en ese primer contacto podría suplantar al compañero. Tampoco hay protección contra repeticiones o reordenaciones de mensajes por parte del servidor.
- **Sin secreto hacia adelante entre renegociaciones.** `S` es fijo hasta que alguien pulsa `r`. Quien obtenga la bóveda, el PIN y `r` lee todos los mensajes cifrados con el `S` actual.
- **Descarte del historial al renegociar.** Es la contrapartida del punto anterior: renegociar es la forma de revocar `S`.

### Limitaciones del prototipo

- **La clave del dispositivo es un archivo sin cifrar** (`.hw_device_<usuario>.key`). En un sistema real estaría en un almacén de claves por hardware (TPM, Secure Enclave, Android Keystore) y no se podría extraer.
- **Las comunicaciones van por HTTP sin TLS.** Fuera de una red de confianza como Radmin VPN, el tráfico (incluidos `V`, `r` y el token) viajaría sin cifrar.
- **El servidor guarda todo en RAM.** Al reiniciarlo se pierden cuentas y mensajes, y los usuarios tienen que volver a registrarse.
- **El borrado de la terminal depende del terminal.** `cls` y `clear` borran también el historial en la consola de Windows y en la mayoría de terminales de Linux, pero no en tmux, screen o sesiones grabadas.
- **El cliente muestra los primeros 8 bytes de `S` en hexadecimal** al acordarlo o recuperarlo, para comprobar a simple vista que los dos coinciden.
- **Solo hay una sala de dos usuarios**, y cualquier usuario con sesión iniciada puede usar la parada de emergencia.

---

## Volver a empezar desde cero

1. Cierra el servidor (`Ctrl+C` o la opción `a`) y los clientes.
2. Borra los archivos locales de cada cliente:

   ```bash
   # Linux / macOS
   rm -f vault_*.json .hw_device_*.key
   ```

   ```powershell
   # Windows (PowerShell)
   Remove-Item vault_*.json, .hw_device_*.key -Force
   ```

3. Arranca de nuevo el servidor y los clientes.

Borra siempre los archivos con el servidor reiniciado. Si el servidor sigue en marcha y conserva el registro:

- sin `.hw_device_<usuario>.key`, el cliente crea una clave de dispositivo nueva y el servidor rechaza su firma (`Firma del dispositivo invalida`), así que el usuario no puede entrar;
- sin `vault_<usuario>.json`, el cliente falla al iniciar sesión porque no encuentra la bóveda.

## Archivos

| Archivo | Contenido |
|---|---|
| `silence.py` | Servidor y cliente. |
| `vault_<usuario>.json` | Bóveda cifrada de cada usuario (se crea al registrarse). |
| `.hw_device_<usuario>.key` | Clave del dispositivo simulada (se crea en el primer arranque del cliente). |
