# App-y-ness: Tenant Mobile App and Backend APIs

App-y-ness is a mobile application for tenants of an apartment complex. Tenants use it to pay rent, buy products that the landlord brews and grows, and receive "fire n' surf" alerts. The landlord's company runs the backend.

## Actors
- **Tenant**: Installs the Mobile App on their own phone, signs in, pays rent, orders products, and receives alerts.
- **Operator Employee**: Landlord staff member who administers tenant data directly in the Oracle database for support and corrections.

## Components
- **Mobile App** (runs on the tenant's phone, outside the company's control): Native iOS/Android app. After login it keeps a session token on the device so tenants stay signed in. It also stores cached account data (rent balance, order history) locally so the app works with poor connectivity.
- **Auth API-y**: Validates tenant username and password, issues session tokens, and reads and writes the Tenants table.
- **Rent API-y**: Lets tenants view rent balance and payment history and submit rent payments. Reads and writes the Rent table and the Tenants table.
- **Buy API-y**: Lets tenants browse products and place orders. Reads and writes the Buy table and the Tenants table. Sends order notifications to the Phone Provider Cloud.
- **Alert API-y**: Receives fire and surf alerts from the government service, looks up affected tenants in the Tenants table, and sends push notifications through the Phone Provider Cloud. It exposes a callback endpoint that the government service calls.
- **Oracle Table B (orders)**, **Oracle Table R (rent)**, **Oracle Table Tenants (tenant accounts, contact details, push tokens, password hashes)**: Oracle database tables on the company network.
- **Phone Provider Cloud** (third party, external): Delivers push notifications to tenants' phones. Notification payloads pass through its servers.
- **Fire 'n' Stuff .gov** (third party, external): Government alert service. Sends alerts to the Alert API-y via a callback and receives requests from it over HTTPS.

## Data flows
- Tenant -> Mobile App: tenant uses the app.
- Mobile App -> Auth API-y: login over HTTPS.
- Mobile App -> Rent API-y: rent queries and payments over HTTPS.
- Mobile App -> Buy API-y: product browsing and orders over HTTPS.
- Auth API-y -> Oracle Table Tenants: credential verification.
- Rent API-y -> Oracle Table R, and -> Oracle Table Tenants.
- Buy API-y -> Oracle Table B, and -> Oracle Table Tenants.
- Alert API-y -> Oracle Table Tenants: looks up tenants to notify.
- Alert API-y -> Phone Provider Cloud: push notifications (payload includes the alert text and the tenant's name).
- Buy API-y -> Phone Provider Cloud: order notifications.
- Phone Provider Cloud -> Mobile App: push delivery.
- Alert API-y -> Fire 'n' Stuff .gov: HTTPS requests.
- Fire 'n' Stuff .gov -> Alert API-y: alert callback (called by the government service).
- Operator Employee -> Oracle Table Tenants: direct administrative access.

## Trust boundaries
- Internet / tenant device <-> Internal Web (Auth, Rent, Buy and Alert APIs and the Oracle tables).
- Internal Web <-> External Web (Phone Provider Cloud and the government service).
