# Acme Knowledge Assistant: RAG Chatbot with Tools

Acme Knowledge Assistant is an internal chatbot for employees. It answers questions using the company's documents and email, and can take actions on the employee's behalf.

## Actors
- **Employee**: Signs in with company SSO, chats with the assistant, and approves nothing automatically (tool actions run without a confirmation prompt).
- **External Sender**: Anyone outside the company who can send email to company mailboxes or share documents with employees.
- **Assistant Administrator**: Edits the system prompt, tool configuration and connector settings.

## Components
- **Chat Web UI** (employee's browser): Single-page app. It renders the model's answer as Markdown, including images and clickable links, and shows source citations.
- **Orchestrator API**: Backend that authenticates the employee, builds each prompt (system prompt, retrieved passages, conversation history, user message), calls the LLM, and executes tool calls the model requests.
- **Identity Provider (SSO)**: External identity service that signs employees in.
- **Retriever and Vector Database**: Stores embeddings and text chunks of indexed documents and emails. Each chunk has an owner and sharing metadata, but the retriever searches the whole index and filters results afterwards in the application.
- **Ingestion Pipeline**: Connectors pull wiki pages, shared drive documents and the contents of employee mailboxes (including mail from external senders) into the index every hour. Content is chunked and embedded without sanitization.
- **LLM Provider API**: Third-party hosted foundation model called over HTTPS. The company's API key authorizes the calls and is billed per token.
- **Tool Executor**: Runs tools the model requests: `send_email` (sends mail as the employee), `create_ticket` (opens tickets in the issue tracker), and `run_python` (data-analysis code interpreter).
- **Code Sandbox**: Container that executes `run_python` code. It has outbound network access so analysts can download datasets.
- **Conversation Store**: Database of each user's chat history and a long-term "memory" of facts the assistant remembers about the user across chats. Memory is updated automatically from conversation content.
- **Secrets Manager**: Holds the LLM provider API key and connector credentials. The Orchestrator reads them at startup into environment variables.
- **Admin Console**: Web page where the Administrator edits the system prompt (which contains internal instructions, tool descriptions and business rules), tool settings and connectors.
- **Third-party Packages and Models**: The Orchestrator uses open-source LLM framework packages and a downloaded embedding model from a public model hub.

## Data flows
- Employee -> Chat Web UI -> Orchestrator API (HTTPS, session cookie).
- Orchestrator API <-> Identity Provider (SSO login).
- Orchestrator API -> Retriever and Vector Database: query; results come back as passages.
- Ingestion Pipeline -> Retriever and Vector Database: indexes content from wiki, drives and mailboxes.
- External Sender -> mailboxes -> Ingestion Pipeline (inbound email content is indexed).
- Orchestrator API -> LLM Provider API: prompt with system prompt, passages, history and user message; response returns.
- Orchestrator API -> Tool Executor -> `send_email`, `create_ticket`, Code Sandbox.
- Orchestrator API <-> Conversation Store: history and memory.
- Orchestrator API <- Secrets Manager: API key and credentials.
- Administrator -> Admin Console -> Orchestrator API: configuration and system prompt.
- Orchestrator API -> Chat Web UI: Markdown answer, rendered in the browser.

## Trust boundaries
- Employee browser <-> Orchestrator API.
- Orchestrator API <-> LLM Provider API (third party).
- External content (email, shared documents) <-> Ingestion Pipeline and Vector Database.
- Orchestrator API <-> Code Sandbox.
