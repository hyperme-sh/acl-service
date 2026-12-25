import os

import uvicorn


def main() -> None:
    from controlplane_api.metrics import start_metrics_server

    start_metrics_server()
    if os.getenv("PLANE_STARTUP_MODE") == "staged":
        from acl_service.plane_startup import create_app

        app = create_app()
    else:
        from acl_service.app import app

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
