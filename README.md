# CertWatch

SSL certificate expiry checker for your domains. One Python file, zero
dependencies, cron/CI friendly.

Expired certificates take sites down and scare users away. CertWatch checks
a list of domains, reports days left per certificate, and exits non-zero
when anything expires within your warning window.

```bash
python certwatch.py example.com api.example.com
python certwatch.py --file domains.txt --warn-days 30 --json
echo $?   # 1 = expired or unreachable (CI-friendly)
```

## Pricing

Free core (MIT) includes all checks. Pro is $19 launch (first 50), then $29,
one-time: strict mode (warnings fail CI) and priority support. The Dev
Safety Pack ($49) unlocks Pro across Safe Router, CostCap, KeyGuard,
EnvDoctor, DepGuard, CertWatch, and CronWatch. Payment via PayPal with
instant license delivery; licenses verify offline.

## Tests

```bash
python -m unittest -v test_certwatch
```

Keywords: ssl certificate expiry checker, tls monitoring, https certificate
expiration alert, domain ssl check, devops, python, cli, open source.
#ssl #tls #devops #python #devtools #opensource #buildinpublic

## License

MIT. See [LICENSE](LICENSE).
