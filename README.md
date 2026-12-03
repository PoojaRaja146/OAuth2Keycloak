# OAuth2 Role-Based Access Control with Quarkus and Keycloak

A Quarkus REST service secured with **OAuth2**, using **Keycloak** as the identity provider. Each endpoint is
protected by **role-based access control (RBAC)**: the service checks the caller's access token with
Keycloak (token introspection) and only allows users with the right roles.

Built as a university project.

## Tech stack

- **Java 21**, **Quarkus** (Quarkus REST, Elytron Security OAuth2)
- **Keycloak 23** as identity and access management server
- **Docker** and **Docker Compose**: Keycloak plus the application, with a pre-configured realm imported at startup
- **Gradle**

## How it works

1. A client gets an access token from Keycloak (realm `myrealm`, client `postman-client`).
2. The client calls the service with `Authorization: Bearer <token>`.
3. The service validates the token through Keycloak's introspection endpoint and reads the user's roles
   from the `roles` claim.
4. `@RolesAllowed` on each endpoint decides whether the request is allowed.

## Endpoints

| Endpoint | Access |
|---|---|
| `GET /api/home` | Everyone (also anonymous) |
| `GET /api/user-profile` | Role `user` |
| `GET /api/admin` | Role `admin` |
| `GET /api/dev` | Role `dev` |
| `GET /api/manager` | Role `manager` |
| `GET /api/manage-user` | Role `manager` **or** `admin` |

Each endpoint returns the caller's name and the authentication scheme, which makes it easy to test which
roles a token carries.

## Running locally

**Prerequisites:** Java 21, Docker

1. Build the application image:

   ```bash
   ./gradlew build -Dquarkus.container-image.build=true
   ```

2. Create a `.env` file with your own secrets (Docker Compose reads it automatically; it is git-ignored):

   ```bash
   cp .env.example .env
   # then edit .env: set KEYCLOAK_ADMIN_PASSWORD and OAUTH2_CLIENT_SECRET
   ```

   `OAUTH2_CLIENT_SECRET` is used both by Keycloak (when it imports the realm) and by the application,
   so the two always match.

3. Start Keycloak and the application:

   ```bash
   docker compose up
   ```

   Keycloak starts on <http://localhost:8080> and imports the realm from `imports/realm-export.json`.
   The service runs on <http://localhost:8081>.

4. Get an access token from Keycloak for one of the test users, then call an endpoint, for example:

   ```bash
   curl -H "Authorization: Bearer <token>" http://localhost:8081/api/user-profile
   ```

For development with live reload, set `OAUTH2_CLIENT_SECRET` in your shell and run `./gradlew quarkusDev`
while Keycloak is running.

## Project structure

```
src/main/java/org/acme/security/oauth2/TokenSecuredResource.java   # secured REST endpoints
src/main/resources/application.properties                          # OAuth2 / Keycloak settings
imports/realm-export.json                                          # Keycloak realm, client, roles, test users
docker-compose.yml                                                 # Keycloak + application
```

## Possible improvements

- Add tests for each role using `quarkus-test-security`
- Validate JWTs locally (OIDC) instead of calling the introspection endpoint on every request
