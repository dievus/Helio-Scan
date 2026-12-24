# Request Map

The **Request map** tab catalogs the request surface of a review and traces values from where they enter the application to where they end up.

It is an inventory and navigation aid. A graph edge does not by itself prove a vulnerability.

## What it catalogs

- URL routes and methods
- Path, query, body, and form parameters
- Request header names
- Cookie names
- Transformations, validation, and authentication checks detected near a flow
- Sinks such as SQL, command execution, filesystem, outbound HTTP, templates, logging, and responses
- Final destinations such as SQL tables, files, hosts, and response bodies

For mobile reviews it also adds:

- Android deep links
- Android content-provider authorities
- Embedded Android and iOS endpoints
- iOS URL schemes

## Graph navigation

Open **Request map** in a completed review.

- The graph starts with routes on the left and destinations on the right.
- Select any node to highlight its connected thread.
- The right-hand panel lists the traced flow steps and links each source location to the source viewer.
- Use the catalog, search box, type filters, **Observed only**, and **Static only** to narrow large graphs.
- Observed nodes come from dynamic traffic. Static nodes come from source analysis.
- When an observed request matches a static parameterized route, the observation is merged into that route instead of creating a duplicate.

## Sources

Static analysis reads first-party source files and OpenAPI JSON documents. It recognizes common route and parameter patterns for:

- Node.js / Express / Fastify / Next.js
- Python / Flask / FastAPI / Django
- Java and Kotlin / Spring MVC / JAX-RS
- PHP / Laravel / Slim
- Go / Gin / Echo / Fiber / net/http
- Ruby / Rails / Sinatra
- ASP.NET
- Swift and Objective-C request/header/cookie patterns

Dynamic observations are merged from web-scan modules and mobile surfaces. Dynamic observations catalog what was seen; they do not invent a static source or sink that was not observed.

## Confidence and limits

- A flow is added only when a source expression or a variable assigned from it appears in a sink call.
- Flows are marked with confidence levels. Blind or indirect flows remain conservative.
- The map is bounded at 500 routes, 2,000 parameters, 2,000 flows, 2,000 nodes, and 4,000 edges by default. The tab shows when a limit is reached.
- Header and cookie values are never displayed or stored by the map. Only names, provenance, and source locations are kept.
- A route that returns data or reads a header is not automatically a finding. Use the findings and attack-path views for exploitability decisions.

## API

```text
GET /api/reviews/:id/request-map
```

The response contains the graph (`nodes`, `edges`), ordered `flows`, summary counts, source roots, and a note when the analysis limit was reached.
