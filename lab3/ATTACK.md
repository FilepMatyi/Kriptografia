# Támadások

## 1. Passzív MITM (mode: passive)
A KeyServer bárki neve alá enged regisztrálni. A proxy a `/control/attack`-kor
előbb lekéri az áldozatok valodi adatait, majd mindkét áldozat neve alá a sajat
URL-jét és sajat rsa kulcsát regisztrálja. 

A `hello` és az `ack` üzeneteket a proxy módosítás nélkül továbbítja, közben
kiolvassa az egyeztetett algoritmust. A `halfsecret` üzeneteket a kliensek a proxy
nyilvános kulcsával titkosítják, így a proxy visszafejti `key_A`-t és `key_B`-t,
majd ugyanazt a titkot újratitkosítja a valódi címzett nyilvános kulcsával és
továbbítja. Így mindkét kliens ugyanarra a közös kulcsra jut, a proxy pedig
szintén kiszámolja K-t, és minden `msg`-et visszafejtve naplóz.

## 2. Aktív CBC bitflipping (mode: bitflip)
A proxy csak az URL-t cseréli le, az áldozatok valodi kulcsát regisztrálja vissza,
így a kulcscserét nem ismeri – csak a titkosított forgalmat látja és továbbítja.

Utalásüzenet (AES-128/CBC/SF), a payload = base64(IV ‖ C):
    OSSZEG=000000100;TOKEN=...;MEGJEGYZES=...

CBC visszafejtés

Eredmény: a fogadó naplójában `UTALAS osszeg=000900100 token=<eredeti>`,
és a beszélgetés hibátlanul folytatódik.