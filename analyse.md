# Анализ Constructor IdP и границы Rust OIDC Provider

Документ для проектирования **переиспользуемого OIDC provider crate** на Rust и **прикладного IdP** (аналог этого репозитория). Основан на коде `/platform/aps/idp` и использовании **IdentityServer4** через пакеты `Constructor.Platform.IdentityServer*`.

---

## 1. Архитектура текущего решения

### 1.1 Runtime-сервисы

| Сервис | Проект | Роль |
|--------|--------|------|
| **identity** (Provider) | `Identity/Provider` | OIDC/OAuth2 issuer, UI логина, внешние IdP, cookie-сессия |
| **identity-api** | `Identity/Api` | Admin REST, mint одноразовых токенов (impersonation/seamless), application tokens — **не** OIDC endpoints |
| **migrate-identity** | `Utils/Migrate.Identity` | EF migrations + seed clients/scopes/users |
| **handlers** | `Identity/Handlers` | Kafka: события платформы → side effects |
| **lockout-expired** | `Identity/Jobs/LockoutExpired` | Cron: lockout по MustChangePassword |

Path base Provider: **`/idp`**. Discovery и token endpoints — стандартные IS4 (`/idp/connect/authorize`, `/connect/token`, …).

### 1.2 Стек

- **.NET 10**, ASP.NET Core Identity + Razor Pages + отдельный auth-frontend (Vite).
- **OIDC engine:** IdentityServer4 (форк/обёртка Constructor), не исходники в этом repo.
- **PostgreSQL:** три EF-контекста (см. §4).
- **Redis:** DataProtection, cache, KV (impersonation/seamless/LTI hints), **ротация signing keys**.

### 1.3 Схема потоков

```mermaid
flowchart TB
  subgraph clients [OAuth/OIDC clients]
    SPA[Web UI / mobile]
    M2M[Backend APIs]
  end

  subgraph provider [Identity Provider]
    IS4[IS4 endpoints]
    UI[Login / Consent / Device UI]
    Ext[External IdP schemes]
    IS4 --> UI
    UI --> Ext
  end

  subgraph stores [Storage]
    CFG[(Configuration DB)]
    OP[(Operational grants DB)]
    APP[(Application users DB)]
    R[(Redis)]
  end

  subgraph api [Identity API]
    REST[REST admin + token mint]
  end

  SPA --> IS4
  M2M --> IS4
  IS4 --> CFG
  IS4 --> OP
  UI --> APP
  REST --> APP
  REST --> CFG
  REST --> R
  IS4 --> R
```

---

## 2. Что даёт IdentityServer4 vs что написано здесь

### 2.1 Пакетный слой (IS4 + Constructor wrappers)

Без этого кода в repo, но используется через NuGet:

- Полный **OAuth2/OIDC Authorization Server**: authorize, token, discovery, JWKS, end session, userinfo.
- **Stores:** clients, scopes, identity resources, secrets, grants (codes, refresh, device).
- **Интеграция AspNetIdentity:** cookie → authorize flow.
- Quickstart: Account, Consent, Device, External login controllers.
- Базовые интерфейсы расширения (см. §3).

### 2.2 Кастом в `Identity/Common`

| Компонент | Назначение |
|-----------|------------|
| `ApplicationDbContext`, `ApplicationUser` | Пользователи, tenant flags, password snapshots |
| `IdentityConfigurationDbContext` | IS4 config + `ClientPattern`, URL patterns, tenant domains mirror |
| `AddPlatformIdentity` | Password policy (Zxcvbn / rules), tenant validators |
| `ClientUrlService` | Разворачивание `{0}` и patterns в concrete redirect/CORS URLs |
| `PublicKeyJwtSecretValidator` | Client auth: JWT assertion + RSA public key в secret |
| `KeyManagement/*` | Redis-backed rotating signing/validation keys |

### 2.3 Кастом в `Identity/Provider`

| Комponent | Назначение |
|-----------|------------|
| `Startup.cs` | Сборка IS4, замена сервисов, 7+ типов external auth, path base |
| Wildcard validators | Redirect, post-logout, CORS, client config |
| `TenantProfileProvider` | Claims: `tid`, LTI, impersonation, username без domain prefix |
| `TenantAwareClaimsService` | Client claims + tenant dedupe |
| `TokenValidator` (fork) | Multi-host issuer / trusted issuers |
| `TenantResourceOwnerPasswordValidator` | ROPC + wrapped username |
| `MustChangePasswordTokenValidator` | Блок grant при MustChangePassword |
| `CustomAuthorizeInteractionResponseGenerator` | ACR → impersonate / seamless / ceremony pages |
| `Provider.Lti` | LTI claims в profile/token |
| UI | Themes, i18n, force change password, pre-login routing |

### 2.4 `Identity/Api`

- JWT resource server (scopes `user`, `identity-tenant-config`, …).
- Частично IS4: `ITokenCreationService` + те же rotating keys для **application tokens** (отдельная семантика subject).
- CRUD users, tenant domains, external provider bindings.
- `POST .../impersonation/token`, `.../seamless/token`, ceremony handoff.

### 2.5 `Migrate.Identity`

- Миграции трёх БД.
- Seed: scopes, identity resources, **~100+ clients** из Helm-generated YAML.
- `ClientSeeder` + `ClientUrlService`: patterns → `ClientRedirectUris` для hostname и tenant domains.

**Вывод для Rust:** IS4 ≈ **80% протокола и plumbing**, но **multi-tenant LMS IdP** живёт в кастомных extension points + втором API + migrate/helm pipeline.

---

## 3. OAuth/OIDC flows в проде

### 3.1 Grant types (Helm seed + код)

| Grant / flow | Использование |
|--------------|----------------|
| **authorization_code** (+ PKCE) | Основные UI-клиенты |
| **refresh_token** | Через `AllowOfflineAccess`, не отдельный grant в mapper |
| **client_credentials** | Большинство backend-сервисов |
| **resource_owner_password** | Legacy: groups-api, bridges |
| **implicit** | В основном LTI clients (`lms-lti-api`, `vrlabs-lti`) |
| **device_flow** | UI есть (`DeviceController`), в Helm clients **не засеяны** |
| **hybrid** | Поддержан в migrate config, в Helm **не используется** |

### 3.2 Scopes (примеры seed)

`openid`, `profile`, `platform`, `user`, `impersonate`, `identity-tenant-config`, LTI IMS (AGS/NRPS), `application-token`, `identity-ceremony-handoff`, domain-specific (`scorm-read-all`, …).

### 3.3 Client authentication

- Shared secret (SHA256 в БД).
- **private_key_jwt / public key:** `JwtBearerClientAssertionSecretParser` + `PublicKeyJwtSecretValidator` (`RsaPublicKeyBase64`).

---

## 4. Хранилища

### 4.1 PostgreSQL

| Контекст | Данные | Тип |
|----------|--------|-----|
| **ApplicationDbContext** | Users, roles, tenant domains, external provider bindings, password snapshots | Operational identity |
| **IdentityConfigurationDbContext** | Clients, scopes, secrets, redirect URIs, **patterns** | Configuration |
| **PersistedGrantDbContext** | Codes, refresh tokens, consent, device codes | Operational OAuth state |

### 4.2 Redis

- DataProtection keys (Provider + Api).
- Distributed cache.
- KV: impersonation/seamless tokens, LTI `message_hint`, ceremony tickets.
- **Rotating JWK** для подписи access/id tokens (Provider + application tokens в Api).

### 4.3 Конфигурация vs runtime

| Configuration (меняется редко) | Operational (runtime) |
|----------------------------------|------------------------|
| Clients/scopes из Helm → migrate | Grants, active sessions |
| Client URL patterns | Expanded redirect URIs после смены tenant domain |
| Static external IdP в Helm | Per-tenant provider enablement в БД |
| Key TTL в config | Текущий набор ключей в Redis |

---

## 5. Extension points IS4 → аналоги для Rust crate

Эти точки — **граница между протоколом и продуктом**. Crate должен вызывать traits/hooks; приложение подставляет реализации.

| IS4 interface | Реализация в IdP | Rust crate trait (предложение) |
|---------------|------------------|--------------------------------|
| `IRedirectUriValidator` | `WildcardRedirectUriValidator` + `UriMatcher` | `RedirectUriValidator` |
| `ICorsPolicyService` | `WildcardCorsPolicyService` | `CorsPolicy` |
| `IClientConfigurationValidator` | `WildcardClientConfigurationValidator` | `ClientConfigValidator` |
| `IProfileService` | `TenantProfileProvider` | `ProfileProvider` |
| `IClaimsService` | `TenantAwareClaimsService` | `ClaimsEnricher` |
| `ITokenValidator` | Custom fork (issuers) | `AccessTokenValidator` (optional override) |
| `IResourceOwnerPasswordValidator` | Tenant-aware ROPC | `ResourceOwnerAuthenticator` |
| `ISecretValidator` | `PublicKeyJwtSecretValidator` | `ClientAuthenticator` (secret + jwt_assertion) |
| `ICustomTokenRequestValidator` | `MustChangePasswordTokenValidator` | `TokenRequestHook` |
| `IAuthorizeInteractionResponseGenerator` | Impersonation/seamless/ceremony | `AuthorizeInteraction` |
| Signing credentials store | Redis rotation | `SigningKeyStore` + `JwksPublisher` |
| `IClientStore` / grant store | EF | `ClientStore`, `GrantStore` |

Crate **не должен** знать про tenants, LTI, Kafka — только вызывать hooks с контекстом (`Client`, `UserId`, `Scopes`, `AuthorizeRequest`).

---

## 6. Фичи: protocol layer vs product layer

### 6.1 Protocol layer (целевой scope **oidc-provider crate**)

Должно быть **стабильным, RFC-ориентированным, framework-agnostic**:

- Discovery (`/.well-known/openid-configuration`).
- JWKS, ротация ключей (pluggable store).
- Authorization Code + **PKCE** (S256).
- Token endpoint: authorization_code, client_credentials, refresh_token.
- Token revocation (RFC 7009) — желательно.
- Token introspection (RFC 7662) — опционально (feature flag).
- UserInfo (OIDC Core).
- End Session (RP-initiated logout) — базовый redirect flow.
- Client registry model: grant types, scopes, secrets, redirect URIs.
- Client authentication: `client_secret_post/basic`, **private_key_jwt** / public key.
- ID Token + Access Token (JWT), настраиваемые lifetime.
- Consent model (hook: need consent? + remember consent).
- Device Authorization Grant — optional feature.
- ROPC — optional, deprecated (для legacy parity с этим IdP).
- Implicit/hybrid — optional, только если нужен LTI parity.
- Error responses OAuth 2.0 (RFC 6749 §5.2).
- State machine grants без утечек (one-time codes, refresh rotation).

### 6.2 Product layer (отдельный **idp-app** / workspace crates)

Всё, что специфично для Constructor LMS и **не** должно быть в core crate:

| Фича | Описание |
|------|----------|
| Multi-tenant `tid`, username wrapping | `{domainPrefix}{user}` |
| Wildcard redirect/CORS `https://*.{host}` | Поверх стандартного exact match |
| Client URL patterns `{0}` + provisioning | При добавлении tenant domain |
| Per-host / wildcard **issuer** validation | `TokenValidator` fork |
| External IdP matrix | Google, Entra, SAML2, Apple, SingPass, … |
| Impersonation / seamless / ceremony | Redis tokens + ACR + custom authorize branches |
| Application tokens | Отдельный issuer semantics в Api |
| LTI 1.3 | Implicit clients + IMS scopes + claims |
| MustChangePassword gate | Custom token request validator |
| Password policy (Zxcvbn, history) | User store + platform tenant-settings |
| Sign-in gates, themes, i18n | UI |
| Identity API (users, domains, providers) | Отдельный binary |
| Helm → migrate seed 100+ clients | Provisioning tool |
| Kafka notifications, lockout jobs | Integrations |

---

## 7. Pipeline конфигурации (Helm → БД)

```
helm/values.yaml + templates/_identity_confg.tpl
    → ConfigMap appsettings (Clients, Scopes, …)
    → Secret hook: clients__{client-key}__clientId / __clientSecrets__0
    → Job migrate-identity
        → ClientSeeder читает Clients:*
        → ClientUrlService: patterns → ClientRedirectUris
    → Runtime: IS4 ClientStore читает Configuration DB
```

Для GitOps/helmfiles: `al_secrets.auth.*` перебивает credentials; **client_id** строка живёт в Secrets + K8s `idp-client-secret-*`.

Rust-эквивалент:

- **Crate:** формат конфига clients (serde), не Helm.
- **App:** helm/k8s job «migrate» как отдельный binary, использующий `ClientStore` trait.

---

## 8. Целевая декомпозиция Rust workspace

### 8.1 Crate `oidc-provider` (или split на несколько)

**Ответственность:** только протокол и типы.

```
oidc-provider/
  discovery, jwks
  authorize/ token / userinfo / endsession / revoke
  flows/: authorization_code, client_credentials, refresh, [device], [ropc]
  pkce, client_auth
  traits/: ClientStore, GrantStore, UserStore (minimal), ProfileProvider,
           RedirectUriValidator, TokenRequestHook, AuthorizeInteraction,
           SigningKeyStore
  types/: Client, AuthorizationCode, TokenResponse, OidcError
```

**Принципы:**

- Нет HTTP framework в core (только request/response structs).
- Feature flags: `device-flow`, `ropc`, `introspection`, `dpop` (future).
- Storage только через async traits.
- Тесты: conformance-style unit tests + `oauth2-test-server`-like in-memory stores.

### 8.2 Crate `oidc-provider-axum` / `hyper` (thin adapter)

- Mapping HTTP ↔ protocol types.
- Middleware: request logging, correlation id.

### 8.3 Application `constructor-idp` (пример)

| Module | Аналог в .NET |
|--------|----------------|
| `idp-server` | `Identity/Provider` minus IS4 |
| `idp-api` | `Identity/Api` |
| `idp-migrate` | `Migrate.Identity` |
| `idp-common` | `Identity/Common` |
| `idp-lti` | `Provider.Lti` |
| `idp-handlers` | Kafka handlers |

---

## 9. Матрица: кто что реализует

| Capability | `oidc-provider` crate | IdP application |
|------------|----------------------|-----------------|
| RFC 6749 token endpoint | ✅ | configures clients |
| OIDC Discovery + JWKS | ✅ | issuer URL per deploy |
| PKCE | ✅ | RequirePkce per client |
| Refresh + rotation | ✅ | lifetimes, MustChangePassword hook |
| Client credentials | ✅ | scopes, client claims |
| Authorization code + login UI | ✅ interaction hooks | **UI + session** |
| User database | trait only | Postgres + password hash |
| Wildcard redirect/CORS | hook trait | default impl `UriMatcher` |
| Multi-tenant claims | hook | `tid`, wrapping |
| External SSO | ❌ | OIDC/SAML clients |
| Impersonation/seamless | ❌ | Redis + ACR |
| LTI | ❌ | dedicated crate |
| Admin REST API | ❌ | separate service |
| 100+ clients seed | ❌ | migrate job + gitops |
| SAML2 | ❌ | product (or external broker) |
| Application tokens | ❌ | Api-only |

---

## 10. Parity roadmap (если строить замену этого IdP)

1. **MVP crate:** discovery, JWKS, client_credentials, code+PKCE, refresh, client store, grant store (Redis/Postgres).
2. **MVP app:** login form (minimal), user store, один tenant, migrate seed.
3. **Constructor parity 1:** wildcard redirect validator, client URL expansion, `tid` claim, client_credentials для backend fleet.
4. **Parity 2:** ROPC tenant-aware, public key client auth, MustChangePassword hook.
5. **Parity 3:** impersonation/seamless (product), Identity API split.
6. **Parity 4:** external IdP federation, LTI, full UI/i18n.

Оценка: crate MVP **2–4 мес** (1–2 dev); full product parity с этим repo **18+ мес** без готового IS4-аналога.

---

## 11. Референсы в репозитории

| Тема | Путь |
|------|------|
| Сборка Provider | `Identity/Provider/Startup.cs` |
| Wildcard redirect | `Identity/Provider/Services/WildcardRedirectUriValidator.cs`, `UriMatcher.cs` |
| Token validation override | `Identity/Provider/Services/TokenValidator.cs` |
| Profile/claims | `Identity/Provider/Services/TenantProfileProvider.cs`, `TenantAwareClaimsService.cs` |
| Authorize ACR | `Identity/Provider/Services/CustomAuthorizeInteractionResponseGenerator.cs` |
| Client URL expansion | `Identity/Common/Services/ClientUrlService.cs` |
| Client seed | `Utils/Migrate.Identity/Seeders/ClientSeeder.cs` |
| Helm clients | `helm/templates/_identity_confg.tpl` |
| Migrate secrets env | `helm/templates/hook-secret-migrate-identity-clients.yaml` |
| External auth | `Identity/Provider/Extensions/AuthenticationBuilderExtensions.cs` |
| Admin API | `Identity/Api/` |
| Key rotation | `Identity/Common/KeyManagement/` |

---

## 12. Design goals для «удобного» provider crate

1. **Как `openidconnect`, но для OP:** чистые типы, без привязки к Axum/Postgres.
2. **Как IS4 hooks:** каждый продуктовый кейс — trait, не fork validator.
3. **Явное разделение configuration store / grant store / user store.**
4. **Документированные extension points** с примером «multi-tenant IdP» и «single-tenant SaaS».
5. **Conformance-first:** PKCE, refresh rotation, client auth methods — тесты с векторами из RFC.
6. **Не тащить UI в core:** `AuthorizeInteraction::LoginRequired { .. }` → приложение рендерит HTML.

---

*Документ сгенерирован для внутренней разработки Rust OIDC stack. Обновляйте по мере изменения `platform/aps/idp`.*
