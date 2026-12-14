# Nyx format lab

A deliberately vulnerable target used only by the integration tests. It
implements one input (`value`) in query, form, JSON, XML, multipart, GraphQL
variables, cookie, header and path locations. The same input reaches a SQL
sink, a shell sink or a filesystem sink, selected by `?mode=sqli|cmdi|lfi`.

> **Local only.** The container binds to `127.0.0.1:18099` and joins the private
> `nyx-format-lab` network. It runs shell commands and reads files on purpose;
> never publish the port or reuse this image outside the test lab.

## Run

```bash
docker compose -f benchmarks/lab/docker-compose.yml build lab runner
docker compose -f benchmarks/lab/docker-compose.yml up -d lab
curl http://127.0.0.1:18099/health
curl 'http://127.0.0.1:18099/api/query?mode=cmdi&value=alice'
```

## Integration tests

```bash
NYX_DOCKER_LAB=http://127.0.0.1:18099 \
  python -m pytest backend/tests/integration/test_format_matrix_docker.py -q
```

The test covers three families (SQLi, CMDi, path traversal) in all nine
locations, executes generated PoCs against the lab, then runs the generated
interactive terminal hand-off inside the disposable `nyx-lab-runner` container
on the same network. The runner types `id`, `pwd`, `recon` and `exit` into the
CMDi prompt, and a raw SQL payload into the SQLi prompt. The host never runs the
hand-off script; only the container does.

## Teardown

```bash
docker compose -f benchmarks/lab/docker-compose.yml down -v
```
