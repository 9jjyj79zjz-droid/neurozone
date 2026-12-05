# NEUROZONE 3.0

Node.js + Express backend with PostgreSQL, secure cookie sessions, password hashing using Node.js scrypt, and an OpenAI-compatible chat API.

## Required environment variables

- `DATABASE_URL`: Render PostgreSQL internal connection string.
- `OPENAI_API_KEY`: API key for the model provider.
- `OPENAI_MODEL`: optional, defaults to `gpt-4o-mini`.
- `OPENAI_BASE_URL`: optional, defaults to `https://api.openai.com/v1`.
- `NODE_ENV`: set to `production` on Render.

## Run locally

```bash
npm install
DATABASE_URL=postgres://... OPENAI_API_KEY=... npm start
```

The app listens on `PORT` and serves `public/index.html`.
