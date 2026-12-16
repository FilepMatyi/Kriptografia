# Deploy

Mindegyik szereplő saját, publikus HTTPS címen fut. Platform: Render (ingyenes).
Szervermentes megoldás (Vercel, Netlify) nem jó: a protokoll állapotot és
háttérmunkát igényel.

## Render beállítás (4 külön Web Service)
- GitHub-repó kiválasztása
- Build Command: `pip install -r lab3/requirements.txt`
- Start Command:
  - KeyServer: `gunicorn --chdir lab3/keyserver app:app`
  - Kliens A:  `gunicorn --chdir lab3/client app:app`
  - Kliens B:  `gunicorn --chdir lab3/client app:app`
  - Attacker:  `gunicorn --chdir lab3/attacker app:app`
- Instance Type: Free (a PORT-ot és a HTTPS-t a Render intézi).

## Környezeti változók
| Szolgáltatás | Változók |
|---|---|
| KeyServer | CONTROL_TOKEN |
| Kliens A  | CLIENT_ID, PUBLIC_URL, KEYSERVER_URL, CONTROL_TOKEN |
| Kliens B  | CLIENT_ID, PUBLIC_URL, KEYSERVER_URL, CONTROL_TOKEN |
| Attacker  | PUBLIC_URL, KEYSERVER_URL, CONTROL_TOKEN |

A PUBLIC_URL a szolgáltatás saját Render-URL-je, a KEYSERVER_URL a telepített KeyServeré.
A CONTROL_TOKEN a Render Environment részébe kerül, nem a repóba.
