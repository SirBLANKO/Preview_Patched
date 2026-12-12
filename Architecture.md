```mermaid
flowchart TD
    Browser["Visitor's Browser"]
    Server["Express Server (Node)<br/>Routes and the fetch"]
    Static["public/<br/>index.html, styles.css"]
    Internal["/internal route<br/>(same server)"]
    Web["Public Website<br/>(the submitted URL)"]

    Browser -->|"POST /preview with a URL"| Server
    Server -->|"Serves home page and CSS"| Static
    Server -->|"Server-side fetch()"| Web
    Server -.->|"Before patch: fetch to localhost"| Internal
    Server -->|"HTML page with the card"| Browser
```

- **Submitting a URL:** The browser posts the form to POST /preview. The server reads the URL, fetches it, pulls out the page's `<title>` and the first 240 characters of text, and sends back a new HTML page with a preview card above the saved cards. Nothing is stored, and there is no database.

- **Which process makes the request:** The Node/Express server process makes the request with `fetch()`, not the visitor's browser. That means the request comes from the server's network, and `localhost` means the server itself. Before the patch, this let a visitor reach the server's `/internal` route through the form. After the patch, every URL and redirect is checked, and addresses that point at the server or a private network are refused.

- **What the home page shows vs. what the server will fetch:** The home page only shows two hard-coded saved cards (Robotics club and Film society) from the `saved` list in `server.js`. The preview form can make the server fetch any URL the visitor types. Before the patch that included internal addresses. After the patch it only includes public http/https addresses.

- **Other routes in server.js:**
  - `GET /` serves `public/index.html`
  - `GET /health` returns `{"ok": true}`
  - `GET /internal` returns a plain-text desk note with release code PREVIEW-4418
  - `POST /preview` fetches the submitted URL
  - Static files such as `/styles.css` are served from `public/`
