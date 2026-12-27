# short-cert-check

Says which of your certificate renewals stop working when Let's Encrypt shortens its certificates.

Let's Encrypt [goes from 90 days](https://letsencrypt.org/2025/12/02/from-90-to-45) to 64 days on 10 February 2027,
and to 45 days on 16 February 2028. A client that counts days from the issue, or a cron job that runs too rarely,
works today and lets the certificate expire after that. acme.sh up to 3.1.2 is one of them: it renews 59 days after
issue, whatever the certificate says.

```
$ short-cert-check ~/.acme.sh /etc/cron.d/certs
/root/.acme.sh/example.com_ecc/example.com.conf
  acme.sh 3.1.2, run by /etc/cron.d/certs:1, up to 1 day apart
  now          90 days  OK      renewed at most 60 days after issue, 30 days before it expires
  2027-02-10   64 days  RISKY   renewed up to 60 days after issue, with 4 days left if that fails
  2028-02-16   45 days  BREAKS  renewed up to 60 days after issue, when it has already expired

/etc/cron.d/certs:2
  lego, up to 31 days apart
  now          90 days  BREAKS  renewed up to 91 days after issue, when it has already expired
  2027-02-10   64 days  BREAKS  renewed up to 65 days after issue, when it has already expired
  2028-02-16   45 days  BREAKS  renewed up to 46 days after issue, when it has already expired
```

It only reads files. It does not use the network, and it does not open `.pem`, `.key` and other files of keys and
certificates.

## Use it

```
go install github.com/Urthella/short-cert-check@latest
```

Name the files or folders that you have. `-` is a crontab on standard input:

```
crontab -l | short-cert-check /etc/letsencrypt/renewal ~/.acme.sh -
```

Exit codes: 0 all is well, 1 something breaks or is risky now or later, 2 something could not be checked.

## What it reads

| Client | Where | What decides |
|---|---|---|
| certbot | `/etc/letsencrypt/renewal/*.conf` | `renew_before_expiry`, `autorenew`, the certbot version, the ACME profile, and `manual` without a hook |
| acme.sh | `~/.acme.sh` | `Le_RenewalDays` and the ACME profile of each certificate, and the rules of the acme.sh in that folder |
| lego | a crontab | `--days`, `--renew-days`, `--dynamic`, `--profile` |
| cert-manager | `.yaml` and `.yml` files | `renewBefore`, `renewBeforePercentage` and `renewal.policy` of Certificates, and the `renew-before` annotations on Ingresses and Gateways |
| the first three | a crontab | the longest time between two runs, options that force a renewal, and options that name one certificate |

- **BREAKS**: in the worst case the renewal comes when the certificate has expired. The worst case is a certificate
  that becomes due just after a run.
- **RISKY**: less than 7 days are left if the renewal fails, or the next run comes too late for a second try. For
  six-day certificates only the second counts. Also: someone has to do it by hand, or the client asks for a new
  certificate more than five times a week, which Let's Encrypt
  [does not allow](https://letsencrypt.org/docs/rate-limits/#new-certificates-per-exact-set-of-identifiers).

`*/60` in the day field is worth a look in your crontab. It reads like "every 60 days", but it means the first of
every month.

## Limits

- It does not read systemd timers. If you give it no crontab that starts the client, it takes it that the client runs
  every day, and says so.
- A cron line that starts your own script says nothing to it, whatever the script does.
- The certificates themselves are not looked at. To see when a certificate expires, or when its CA wants it to be
  renewed, use [ari-check](https://github.com/Urthella/ari-check).
- Clients that ask the CA when to renew (ARI) are taken to renew after two thirds of the lifetime. That is what Let's
  Encrypt recommends, but the CA may answer something else.
- For cert-manager, every issuer is taken to be Let's Encrypt. Render Helm charts first (`helm template`), and for what
  is in the cluster now: `kubectl get certificates -A -o yaml > now.yaml`. `renewal.windows` is reported as not checked.
- Lifetimes are of the default profile, except where a file or a cron line names another one.
- lego 4 renews 30 days before the expiry, and lego 5 after two thirds. A cron line does not say which one it is, so
  `lego renew` counts as version 4, and `lego run` is not judged unless it has `--renew-days` or
  `--renew-force`.
- For acme.sh, the script has to be in the folder above the certificate's, where its installer puts it.

The renewal rules come from the source of certbot 5.10, acme.sh 3.0.7 to 3.1.8, lego 4 and 5, and cert-manager, read in
December 2026.

## License

MIT
