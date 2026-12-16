# Lab3 – RSA + tömbtitkosító „PKI”


## Felépítés
- `keyserver/app.py` 
- `client/app.py` 
- `attacker/app.py` 
- `common/utils.py` 

## Futtatás helyben (a repó gyökeréből)
    pip install -r lab3/requirements.txt
    python lab3/keyserver/app.py
    CLIENT_ID=azim1234-1 PUBLIC_URL=http://localhost:9001 PORT=9001 python lab3/client/app.py
    CLIENT_ID=azim1234-2 PUBLIC_URL=http://localhost:9002 PORT=9002 python lab3/client/app.py
    PUBLIC_URL=http://localhost:9003 PORT=9003 python lab3/attacker/app.py

Beszélgetés indítása:
    curl -X POST http://localhost:9001/control/start \
      -H "X-Control-Token: titok" -H "Content-Type: application/json" \
      -d '{"peer":"azim1234-2","transfer":{"amount":"000000100","token":"3f9a1c0b7d2e4a65"}}'

## Környezeti változók
CLIENT_ID, PUBLIC_URL, KEYSERVER_URL, CONTROL_TOKEN, ALGORITHMS (JSON tömb), PORT.
A kódban nincs beégetett cím.

## Közös kulcs
K = SHA-256(key_A ‖ key_B)[0:L].
L: AES-128→16, AES-192→24, AES-256→32, DES→8, 3DES→24, VIGENERE-BIN→16.

## Tesztek
    pytest lab3/tests -v
Lefedi: KeyServer (register/lookup/felülírás/404/400), RSA-OAEP oda-vissza,
a 3.3 tesztvektort, az algoritmusválasztást és a szimmetrikus üzenettitkosítást.