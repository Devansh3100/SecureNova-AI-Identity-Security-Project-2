import json
from os import environ as env
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import Flask, redirect, request
from markupsafe import escape

from auth0_server_python.auth_server.server_client import ServerClient
from auth0_server_python.auth_types import (
    LogoutOptions,
    StartInteractiveLoginOptions,
    StateData,
    TransactionData,
)
from auth0_server_python.store.abstract import AbstractDataStore


load_dotenv()

app = Flask(__name__)


class MemoryStore(AbstractDataStore):
    def __init__(self, secret, model):
        super().__init__({"secret": secret})
        self.model = model
        self.data = {}

    async def set(self, identifier, state, **_):
        data = (
            state.model_dump()
            if hasattr(state, "model_dump")
            else state
        )
        self.data[identifier] = data

    async def get(self, identifier, options=None):
        data = self.data.get(identifier)

        if not data:
            return None

        try:
            return self.model.model_validate(data)
        except Exception:
            return None

    async def delete(self, identifier, **_):
        self.data.pop(identifier, None)

def auth0():
    session_secret = env.get("AUTH0_SECRET")

    if not session_secret:
        raise RuntimeError("AUTH0_SECRET is missing from .env")

    return ServerClient(
        domain=env.get("AUTH0_DOMAIN"),
        client_id=env.get("AUTH0_CLIENT_ID"),
        client_secret=env.get("AUTH0_CLIENT_SECRET"),
        redirect_uri=env.get("APP_BASE_URL") + "/callback",
        authorization_params={
            "scope": "openid profile email offline_access",
            "audience": "https://securenova-ai-api",
        },
        state_store=MemoryStore(
            session_secret,
            StateData,
),
        transaction_store=MemoryStore(
            session_secret,
            TransactionData,
),
    )


@app.route("/")
async def home():
    user = await auth0().get_user({"request": request})

    head = "<!DOCTYPE html><title>SecureNova AI</title>"

    if user:
        return f"""
            {head}
            <h1>SecureNova AI</h1>
            <p>Logged in as {escape(user.get("email", ""))}</p>

            <h2>User Profile</h2>
            <pre>{escape(json.dumps(user, indent=2))}</pre>

            <p>
                <a href="/token">Get Access Token</a>
            </p>

            <p>
                <a href="/logout">Logout</a>
            </p>
        """

    return f"""
        {head}
        <h1>SecureNova AI</h1>
        <p>You are not logged in.</p>

        <p>
            <a href="/login">Login</a>
        </p>

        <p>
            <a href="/login?screen_hint=signup">Sign Up</a>
        </p>
    """


@app.route("/login")
async def login():
    url = await auth0().start_interactive_login(
        options=StartInteractiveLoginOptions(
            authorization_params=dict(request.args),
        ),
        store_options={"request": request},
    )

    return redirect(url)


@app.route("/callback")
async def callback():
    try:
        await auth0().complete_interactive_login(
            url=request.url,
            store_options={"request": request},
        )

        return redirect("/")

    except Exception as e:
        app.logger.exception("Callback error")
        return f"Login failed: {escape(str(e))}", 400


@app.route("/token")
async def token():
    try:
        user = await auth0().get_user({"request": request})

        if not user:
            return redirect("/login")

        access_token = await auth0().get_access_token(
            audience="https://securenova-ai-api"
        )

        return f"""
            <h1>Access Token</h1>
            <pre>{escape(access_token)}</pre>
            <p><a href="/">Back to Home</a></p>
        """

    except Exception as e:
        app.logger.exception("Token error")
        return f"""
            <h1>Token Error</h1>
            <pre>{escape(str(e))}</pre>
            <p><a href="/">Back to Home</a></p>
        """, 500


@app.route("/logout")
async def logout():
    url = await auth0().logout(
        options=LogoutOptions(
            return_to=env.get("APP_BASE_URL")
        ),
        store_options={"request": request},
    )

    return redirect(url)


if __name__ == "__main__":
    base_url = env.get("APP_BASE_URL")

    parsed_url = urlparse(base_url)

    app.run(
        host=parsed_url.hostname or "localhost",
        port=parsed_url.port or 5000,
        debug=True,
    )