# Deployment guide

## Docker
```bash
docker build -t phishguard .
docker run -p 5000:5000 phishguard        # open http://localhost:5000
```
The image trains the model at build time from any CSV in `data/` (copy your Kaggle CSV there first) or the synthetic demo set.

Persist scan history by mounting a volume over the database file:
```bash
docker run -p 5000:5000 -v phishguard-data:/app/data -e DB_PATH=/app/data/scans.db phishguard
```

## Environment variables
| Variable | Purpose |
|---|---|
| `PORT` | Port to listen on (default 5000) |
| `DB_PATH` | SQLite file location (default `scans.db` next to `app.py`) |
| `ENABLE_DOMAIN_AGE` | Set to `1` to look up domain registration age through the public RDAP service |

## Render / Railway / Fly.io
Create a web service from the GitHub repo, choose the Docker runtime, and set `PORT` if the platform does not. Free tiers have temporary disks, so scan history resets on redeploy unless you attach a volume.

## Production checklist
Run behind HTTPS, keep `debug` off (the default), and add rate limiting (for example Flask-Limiter) before exposing the scanner publicly.
