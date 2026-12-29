# Lab applications

Test **only** these deliberately vulnerable applications, running on your own computer.
Never point any module at a real website or a system you do not own.

## Juice Shop (used by all modules)

```
docker run --rm -p 127.0.0.1:3001:3000 bkimminich/juice-shop
```
Open http://127.0.0.1:3001 and create your own test account inside the shop.

## VAmPI (small API, good for authorization tests)

```
docker run --rm -e vulnerable=1 -p 127.0.0.1:5000:5000 erev0s/vampi:latest
```
Open http://127.0.0.1:5000/createdb once to create the sample users and books.

## crAPI (larger API)

Follow the setup instructions in the OWASP crAPI repository on GitHub. Bind it to 127.0.0.1 only.

## Sample extensions and project (Person 3)

`ext-v1/`, `ext-v2/` (two versions of a test extension) and `vuln-app/` (an old `requirements.txt`) are committed in this folder.

## Rules

- Bind every lab to `127.0.0.1`, never `0.0.0.0`.
- Use test accounts created in the lab. Do not commit their passwords or tokens.
- Stop the containers when you finish (`Ctrl+C`).
