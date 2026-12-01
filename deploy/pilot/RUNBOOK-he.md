# BLACKBOX פיילוט — מדריך הפעלה לבעלים

> **מצב:** פיילוט במצב production (`BLACKBOX_ENV=prod`), **נתונים סינתטיים בלבד, לא מאושר ל־production**.
> הערכה עברה במלואה על Mac מול תחליפים מקומיים (ראו README.md). עוד לא רצה מול Supabase/B2/השרת האמיתיים.

כל הפקודות רצות **על השרת** בתור המשתמש `blackbox`, אלא אם כתוב "מהמחשב שלך".
`PILOT_HOME=/opt/blackbox`. הקוד נמצא ב־`/opt/blackbox/src`.

---

## 0. הכנת השרת (פעם אחת, כ־root או עם sudo)

```bash
sudo adduser --system --group --home /opt/blackbox --shell /bin/bash blackbox
sudo usermod -aG docker blackbox            # הרשאה ל־Docker (שווה ערך ל־root על השרת — זה ידוע)
sudo apt-get install -y jq openssl python3 xxd curl
sudo -iu blackbox
mkdir -p /opt/blackbox && chmod 750 /opt/blackbox
```

לא נוגעים בשום קונטיינר/רשת/volume של האפליקציות האחרות. כל מה של BLACKBOX מתחיל ב־`bbpilot-`.

## 1. העברת הקוד (מהמחשב שלך)

```bash
PILOT_HOME=/opt/blackbox deploy/pilot/ship.sh push blackbox@<כתובת-השרת>
```
(שולח `git archive` של ה־commit הנוכחי, בלי היסטוריה ובלי קבצים מקומיים.)

על השרת:
```bash
cp /opt/blackbox/src/deploy/pilot/pilot.env.example /opt/blackbox/pilot.env
nano /opt/blackbox/pilot.env        # שמות, Supabase, B2 — לפי הסעיפים הבאים
PILOT_HOME=/opt/blackbox /opt/blackbox/src/deploy/pilot/gen-secrets.sh
```

## 2. DNS (אצל ספק הדומיין tevel.space)

| סוג | שם | ערך |
|---|---|---|
| A | `blackbox` | כתובת ה־IP הציבורית של השרת |
| A | `kas.blackbox` | אותה כתובת |

(אם יש IPv6 לשרת — גם AAAA. אם הדומיין ב־Cloudflare: **DNS only**, בלי פרוקסי, כדי ש־Caddy יקבל תעודה.)

## 3. Supabase — שני פרויקטים נפרדים

1. ב־supabase.com: **New project** → שם `blackbox-main`, אזור **Central EU (Frankfurt) — eu-central-1**, סיסמת DB חזקה.
2. שוב: `blackbox-ledger`, אותו אזור, סיסמה **אחרת**.
3. בכל פרויקט: **Project Settings → Database → SSL Configuration** → להפעיל **Enforce SSL**, ולהוריד **Download certificate**.
   שני הפרויקטים חתומים באותו root CA של Supabase; שומרים קובץ אחד:
   `/opt/blackbox/secrets/supabase-ca.pem`
4. בכל פרויקט: כפתור **Connect** → **Session pooler** (פורט 5432). רושמים את ה־host (למשל `aws-0-eu-central-1.pooler.supabase.com`)
   ואת שם המשתמש `postgres.<project-ref>`. ב־`pilot.env`:
   - `PILOT_MAIN_DB_HOST`, `PILOT_MAIN_DB_USER_SUFFIX=.<ref של main>`
   - `PILOT_LEDGER_DB_HOST`, `PILOT_LEDGER_DB_USER_SUFFIX=.<ref של ledger>`
5. סיסמאות ה־DB (של `postgres`) לקבצים — רק לשלב ההתקנה:
   ```bash
   printf '%s' 'סיסמת-main'   > /opt/blackbox/secrets/main-admin.pw
   printf '%s' 'סיסמת-ledger' > /opt/blackbox/secrets/ledger-admin.pw
   chmod 600 /opt/blackbox/secrets/*.pw
   ```

`postgres` של Supabase משמש **רק** ל־`db-init` (יצירת roles ו־databases). כל התהליכים רצים עם roles משלהם
(`bb_owner`, `bb_app`, `bb_lgown`, `bb_lgw`, `bb_keycloak`, `bb_opentdf`) — כולם NOSUPERUSER NOBYPASSRLS, וה־db-init
עוצר אם אחד מהם קיבל הרשאה חזקה.

**סיכון שעוד לא נבדק:** ה־pooler של Supabase צריך לקבל חיבור ל־databases שאינם `postgres` (`blackbox`, `bb_ledger`,
`bb_keycloak`, `bb_opentdf`) ומשתמשים בשם `<role>.<ref>`. אם `db-init` או `up` נכשלים בחיבור — לעצור ולדווח.

## 4. Backblaze B2 — עוגן נגד rollback

1. **Buckets → Create a Bucket**: שם (למשל `bb-pilot-anchor`), **Private**, **Object Lock: Enable** (חייב בזמן היצירה; אי אפשר להוסיף אחר כך).
   בלי default retention — המערכת שמה COMPLIANCE ל־30 יום על כל checkpoint בעצמה.
2. ב־`pilot.env`: `PILOT_WORM_BUCKET`, וה־endpoint מדף ה־bucket: `PILOT_WORM_ENDPOINT=https://s3.<region>.backblazeb2.com`,
   `PILOT_WORM_REGION=<region>` (למשל `eu-central-003`).
3. המפתחות נוצרים **אחרי** `db-init` (צריך את ה־ledger id, בקובץ `/opt/blackbox/run/ledger.id`).
   ב־**Application Keys → Add a New Application Key** (או ב־B2 CLI עם יכולות מדויקות):

   | מפתח | Bucket | File name prefix | הרשאה | קובץ |
   |---|---|---|---|---|
   | runtime (כותב) | רק ה־bucket הזה | `ledger/<ledger-id>/` | Read and Write | `secrets/worm-runtime.cred` |
   | reader | רק ה־bucket הזה | `ledger/<ledger-id>/` | Read Only | `secrets/worm-reader.cred` |
   | bootstrap (זמני) | רק ה־bucket הזה | ריק (כל ה־bucket) | Read and Write | `secrets/worm-bootstrap.cred` |

   ב־B2 CLI אפשר לצמצם עוד (בלי `deleteFiles`, בלי `bypassGovernance`), למשל לכותב:
   `listBuckets,readBuckets,listFiles,readFiles,writeFiles,readBucketRetentions,readFileRetentions,writeFileRetentions`.
   פורמט כל קובץ (שתי שורות, `chmod 600`):
   ```
   access_key_id=<keyID>
   secret_access_key=<applicationKey>
   ```
4. **מיד אחרי `anchor-bootstrap`**: למחוק את מפתח ה־bootstrap ב־B2 ואת הקובץ `secrets/worm-bootstrap.cred`.
5. **bucket שני למסמכים המוצפנים** (אפשר מיד): **Create a Bucket** → שם (למשל `bb-pilot-documents`), **Private**,
   **בלי Object Lock**. מפתח נפרד: **Add a New Application Key** → רק ה־bucket הזה, **Read and Write**, בלי prefix →
   `secrets/objects.cred` (אותו פורמט). ב־`pilot.env`: `PILOT_OBJECT_ENDPOINT`, `PILOT_OBJECT_REGION`, `PILOT_OBJECT_BUCKET`.
   השרת שומר שם רק את ה־ciphertext שה־Desktop הצפין אצל המשתמש.

**סיכון שעוד לא נבדק:** כותב ה־checkpoints שולח `If-None-Match: *` ו־checksum SHA-256. אם B2 לא תומך — הכתיבה נכשלת,
והמערכת **נסגרת** (מסרבת לשחרר מפתחות) אחרי 5 דקות. זה יופיע ב־`ship.sh smoke` (`rollback_anchor`). לעצור ולדווח.

## 5. Caddy המשותף — בלוק אחד חדש

הקובץ: `/opt/blackbox/src/deploy/pilot/caddy/blackbox.caddy` (שני site blocks: `blackbox.tevel.space`, `kas.blackbox.tevel.space`).
ה־snippet מפרסם מ־Keycloak **רק** את ה־realm `blackbox` ואת `/auth/resources/` (ה־master realm וה־admin console מחזירים 404).
1. לבדוק איך Caddy רץ: `systemctl status caddy` (שירות על השרת) או `docker ps | grep -i caddy` (קונטיינר).
2. **שירות על השרת:** בסוף ה־Caddyfile הקיים להוסיף שורה אחת:
   `import /opt/blackbox/src/deploy/pilot/caddy/blackbox.caddy` → `sudo systemctl reload caddy`.
   המשתמש של Caddy צריך לקרוא את `/opt/blackbox/public/internal-ca.pem` (`chmod o+x /opt/blackbox`).
3. **Caddy בקונטיינר:** הוא לא מגיע ל־`127.0.0.1` של השרת. אפשרויות: Caddy עם `network_mode: host`, או
   `PILOT_BIND_IP=<IP של docker0, בדרך כלל 172.17.0.1>` ב־`pilot.env` + אותה כתובת ב־snippet, + mount של הקובץ
   `internal-ca.pem` לתוך הקונטיינר. לא משנים שום דבר אחר בקונפיגורציה הקיימת.
4. הקונטיינר `control` מגיע ל־`https://blackbox.tevel.space` דרך Caddy (`PILOT_PUBLIC_ADDR=host-gateway`); Caddy צריך להאזין על 443 בכל הממשקים (המצב הרגיל).

## 6. סדר ההתקנה (פעם אחת)

```bash
export PILOT_HOME=/opt/blackbox; K=/opt/blackbox/src/deploy/pilot
$K/ship.sh build            # images ל־arm64, על השרת (כמה דקות)
$K/ship.sh bao-init         # OpenBao: מפתח חתימה ed25519 שלא ניתן לייצוא; root token מבוטל בסוף
#   -> לשמור עותק מוצפן של /opt/blackbox/secrets/bao-init.json מחוץ לשרת (המקור נשאר כאן ל־unseal)
$K/ship.sh db-init          # roles + databases בשני הפרויקטים, migrations, ledger. מדפיס ledger id
#   -> עכשיו ליצור את 3 מפתחות B2 (סעיף 4) עם ה־prefix: ledger/<ledger id>/
$K/ship.sh anchor-bootstrap # מציג את ה־head של ה־ledger ומבקש להקליד אותו (פעולת אדם, פעם אחת)
#   -> למחוק את מפתח ה־bootstrap ב־B2 ואת secrets/worm-bootstrap.cred
$K/ship.sh up               # מעלה הכל; ממתין ל־Keycloak; מגדיר realm; ממתין ל־readyz
$K/ship.sh smoke            # חייב להסתיים ב־SMOKE PASSED
$K/ship.sh user you@example.com          # סיסמה זמנית; בכניסה הראשונה: סיסמה חדשה + אפליקציית אימות
$K/ship.sh tenant acme you@example.com   # חברה (tenant) שאתה הבעלים שלה, דרך ה־ledger
$K/ship.sh member <tenant-id> friend@example.com member   # משתמש נוסף (קודם: ship.sh user friend@example.com)
```
הסיסמה הזמנית של כל משתמש נכתבת לקובץ `run/user-*.tmppw` (0600), לא למסך. למסור אותה ולמחוק את הקובץ.
כניסה: `https://blackbox.tevel.space`.

## 6א. מסמכים מוגנים (Desktop)

1. **בממשק (בעלים):** ב־workspace → מצב קליטה **opaque** (העלאה מוצפנת); dataset; מסמך (asset); הרשאת view למשתמש.
2. **מדיניות OpenTDF למסמך** (פעם אחת לכל מסמך חדש, אידמפוטנטי):
   `$K/ship.sh provision <tenant-id> <asset-id>`
3. **הגדרת ה־Desktop אצל המשתמש:** הקובץ `/opt/blackbox/public/desktop-settings.json` → להעתיק ל־
   `~/Library/Application Support/dev.blackbox.viewer/settings.json` ולתקן את `ca_file` לנתיב מלא של קובץ PEM עם
   שורשי Let's Encrypt (ISRG Root X1 + X2 מ־letsencrypt.org). הלקוח: `bb-desktop` (PKCE, DPoP, redirect `http://127.0.0.1/*`).
4. **אישור מכשיר:** בפתיחה הראשונה ה־Desktop רושם את המכשיר (ממתין). בעלים/מנהל מאשר ב־web: **Security → Devices → Approve**
   (אי אפשר לאשר מכשיר של עצמך).
5. העלאה (בעלים/מנהל, מה־Desktop בלבד) → פתיחה (משתמש עם הרשאה, מכשיר מאושר) → שחרור מפתח מה־KAS. ביטול הרשאה ב־web
   חוסם פתיחה נוספת.

## 7. אחרי restart של השרת

OpenBao עולה **נעול**. בלי unseal אין checkpoints חדשים, והמערכת נסגרת אחרי 5 דקות. להוסיף unit:
```ini
# /etc/systemd/system/bbpilot-unseal.service
[Unit]
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
User=blackbox
Environment=PILOT_HOME=/opt/blackbox
ExecStartPre=/bin/sleep 20
ExecStart=/opt/blackbox/src/deploy/pilot/ship.sh unseal
[Install]
WantedBy=multi-user.target
```
`sudo systemctl enable bbpilot-unseal`.

**חשוב:** מפתח ה־unseal (`secrets/bao-init.json`) וטוקן החתימה נשמרים **על השרת** (כדי לפתוח אחרי restart ולחתום).
מי ששולט בשרת יכול לחתום checkpoints — בפיילוט, אבטחת העוגן = אבטחת השרת. לשמור עותק גיבוי מוצפן מחוץ לשרת.

טוקן החתימה מתחדש כל 32 יום — להוסיף cron שבועי (המשתמש `blackbox`):
`0 4 * * 1 PILOT_HOME=/opt/blackbox /opt/blackbox/src/deploy/pilot/ship.sh renew-signer`
(`ship.sh smoke` נכשל אם נשארו פחות מ־7 ימים.)

## 7א. שחזור טוקן החתימה (פג תוקף או אבד)

אם ה־cron לא רץ יותר מ־32 יום, או שהטוקן בוטל/אבד, ה־reconciler לא יכול לחתום checkpoints, והמערכת נסגרת (fail closed).
`renew-signer` לא יעזור — צריך טוקן חדש. ה־root token בוטל ב־bao-init, לכן מייצרים root token זמני בעזרת מפתח ה־unseal
(מתוך `secrets/bao-init.json`, השדה `unseal_keys_b64`):

```bash
export PILOT_HOME=/opt/blackbox; K=/opt/blackbox/src/deploy/pilot
PILOT_BAO_GENERATE_ROOT=1 $K/ship.sh bao-restart                       # פותח חלון ליצירת root (OpenBao נפתח מחדש + unseal)
PILOT_ROOT_TOKEN_FILE=/opt/blackbox/run/root.token $K/ship.sh generate-root   # root token → קובץ 0600; החלון נסגר אוטומטית בסוף
PILOT_ROOT_TOKEN_FILE=/opt/blackbox/run/root.token $K/ship.sh rotate-signer   # טוקן חתימה חדש; ה־root מבוטל בסוף
rm -f /opt/blackbox/run/root.token
$K/ship.sh smoke                                                        # נכשל אם החלון פתוח
```
מה קורה מאחורי הקלעים (שקול ל־`bao operator generate-root` הרגיל): `generate-root` מתחיל ניסיון ב־`sys/generate-root`
(OTP נוצר בשרת), שולח את מפתח ה־unseal מתוך `secrets/bao-init.json` ב־stdin, ומפענח את ה־root token מקומית — שום סוד לא
מופיע בשורת פקודה. בלי `PILOT_BAO_GENERATE_ROOT=1` הנקודה סגורה (`disable_unauthed_generate_root_endpoints = true` בקונפיגורציה).
החלון לא יכול להישאר פתוח: `generate-root` ו־`rotate-signer` מפעילים את OpenBao מחדש סגור בסיום (גם בכישלון);
`PILOT_BAO_GENERATE_ROOT` מתקבל רק יחד עם `bao-restart` ונדחה אם הוא ב־`pilot.env`; `smoke` מדווח על מצב החלון ונכשל אם הוא פתוח.
אם `rotate-signer` נעצר באמצע, הוא מדפיס שה־root token עדיין תקף (לבטל!) ואיפה נמצא טוקן החתימה החדש.

`rotate-signer`: יוצר טוקן חתימה חדש (אותה מדיניות, מחזורי 32 יום), מחליף את `secrets/bao-signer.token` באופן אטומי,
מבטל את הטוקן הישן אם הוא עוד תקף, טוען אותו ל־reconciler ומפעיל אותו מחדש, ובסוף **מבטל את ה־root token** ובודק שהוא לא עונה.
הקובץ חייב להיות 0600 ושל המשתמש `blackbox`; הנתיב עובר במשתנה סביבה בלבד. אחר כך: `ship.sh smoke` (חייב לעבור).

## 8. תחזוקה

- סטטוס: `ship.sh status`; לוגים: `docker logs bbpilot-control` (וכו').
- עצירה: `ship.sh down` (נתונים וסודות נשמרים). עדכון קוד: `push` מהמחשב → `build` → `up`.
- **גיבוי:** עותק מוצפן של `secrets/` ו־`bao-init.json` מחוץ לשרת (המקור נשאר על השרת). שחזור DB/ledger ישן מה־checkpoint האחרון **ייחסם בכוונה**
  (זה בדיוק מה שהעוגן מגלה) — דורש החלטה אנושית ו־anchor-bootstrap חדש.
- פרויקטי Supabase בחינם נעצרים אחרי שבוע בלי פעילות → המערכת תיסגר (fail closed). להפעיל מחדש מהדשבורד.

## מה לא קיים בפיילוט
סוכנים/sandbox/secrets broker, מסוף Supervisor (kill/audit), נתוני דמו אוטומטיים,
באנר בממשק (יש רק שם ה־realm במסך הכניסה). פירוט ב־README.md.
