# WhatsApp AI Complaint Agent & Secure CRM

An agentic AI customer support system that lets customers register service complaints on **WhatsApp**, 24/7, in **English, Urdu and Roman Urdu**. The AI agent verifies the invoice and warranty, confirms the details with the customer, creates a ticket and alerts the manufacturer automatically. Staff manage every complaint in a **secure CRM dashboard**.

Built with **n8n**, **OpenAI**, the **Meta WhatsApp Cloud API**, **PostgreSQL** and **Node.js**, deployed on **Railway** cloud.

> This repository is a portfolio version of a project I built as an AI Engineer. Client names, data, phone numbers, IDs and credentials have been removed. It contains the secure login server and the system design; the n8n workflows and the full dashboard are described below.

![Architecture](docs/architecture.png)

## What it does

1. A customer sends a message on WhatsApp.
2. The AI agent (OpenAI, with conversation memory and a custom knowledge base of branches, products, warranties and policies) understands the problem and asks follow-up questions.
3. It asks for the invoice number and **verifies the invoice and warranty** against the database.
4. It summarises the complaint and registers it **only after the customer confirms**.
5. A sub-workflow creates a ticket number, sets the priority (safety issues such as sparks, smoke or gas are marked urgent) and saves the complaint.
6. The manufacturer's service team is **alerted on WhatsApp** (approved template, with a text-message fallback).
7. Every step is written to an activity log, and the complaint appears live in the CRM.

## n8n workflows

| Workflow | Trigger | Main steps |
| --- | --- | --- |
| WhatsApp AI Agent | WhatsApp message | AI Agent with OpenAI chat model, memory per customer, tools: *Verify Invoice* and *Register Complaint* |
| Register Complaint (sub-workflow) | Called by the AI agent | Normalise invoice number, find invoice, build ticket, save complaint, upsert customer, notify manufacturer, log activity |
| CRM API | Webhook (POST) | Validate request, route action, read all tables or update a complaint, log activity, optional WhatsApp message to the customer on resolution |

**Data tables:** Complaints, Customers, Invoices, Manufacturers, Complaint Activity (stored in PostgreSQL).

## Secure login server (this repo)

`server.js` sits in front of the CRM dashboard. It uses only built-in Node.js modules (`http`, `crypto`, `fs`), with no external packages.

![Login flow](docs/login-flow.png)

- **Password check:** scrypt hashes with a random salt, compared in constant time (`timingSafeEqual`).
- **Sessions:** stateless cookie signed with HMAC-SHA256; `HttpOnly`, `Secure`, `SameSite=Lax`; 8 hours, or 30 days with "Keep me signed in".
- **Password change signs the user out everywhere** (the session carries a stamp of the current password).
- **Brute-force protection:** 5 failed attempts per email or IP lock sign-in for 15 minutes; failures are slowed down.
- **CSRF and clickjacking protection:** Origin check on every POST, `X-Frame-Options: DENY`, HSTS, `nosniff`, `no-store`, and a nonce-based Content Security Policy on the login page.
- **API gateway:** the browser never calls n8n directly. `/api/crm` checks the session and role, adds the signed-in user's name to every change for the audit log, and forwards the request with a secret header, so the n8n address and key never reach the browser.
- **Roles:** `admin`, `agent` (can update complaints), `viewer` (read only).

![Login page](docs/login-page.png)

## Run it

```bash
cp .env.example .env        # fill in your values (never commit .env)
npm run hash-password       # optional: store a hash instead of a plain password
npm start                   # http://localhost:8080
```

Set the same variables on your host (for example Railway → Variables). The server refuses to start if `SESSION_SECRET` (32+ characters), `N8N_CRM_API_URL` or an admin user is missing. Put your dashboard page in `web/index.html`; it is served only to signed-in users.

## Tech stack

n8n · OpenAI (LLM agent with tool calling and memory) · Meta WhatsApp Cloud API · Webhooks / REST API · PostgreSQL · Node.js · HTML, CSS, JavaScript · Railway · GitHub

## Author

**Aqsa Khan**, AI Engineer · [LinkedIn](https://linkedin.com/in/aqsa-khan-243881189)
