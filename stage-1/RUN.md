# Exposure — Stage 1

## Build and Run

From the `stage-1` directory, build and start the service on port `8080` with a single command:

```sh
docker build -t exposure-stage-1 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```

To run in detached mode with a named container (preserving `/app/data` across `docker kill` / `docker restart`):

```sh
docker build -t exposure-stage-1 . && docker run -d --name exposure-stage-1 -p 8080:8080 -e PORT=8080 exposure-stage-1
```

## Health Check

```sh
curl -fsS http://127.0.0.1:8080/health
```
