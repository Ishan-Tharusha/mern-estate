# MERN Estate

A real-estate web application built with the MERN ecosystem. The repository contains a React client and an Express/MongoDB API for user authentication and property-related functionality.

## Tech Stack
- React
- Node.js and Express
- MongoDB with Mongoose
- JSON Web Tokens
- bcryptjs
- Tailwind CSS (client)

## Repository Structure
- `api/` — Express API, route handlers, models, and utilities.
- `client/` — frontend application.
- `package.json` — backend development and start scripts.

## Getting Started

**Prerequisites:** Node.js, npm, and a MongoDB database.

```bash
git clone https://github.com/Ishan-Tharusha/mern-estate.git
cd mern-estate
npm install
```

Create an `.env` file in the project root and configure the MongoDB connection string:

```env
MONGO=your_mongodb_connection_string
```

Start the API:

```bash
npm run dev
```

The API is configured to listen on port `3000`.

Install and start the client separately:

```bash
cd client
npm install
npm run dev
```

Check the client configuration for any required API base URL or additional environment variables before running it.

## Backend Scripts
- `npm run dev` — start the API with nodemon.
- `npm start` — start the API with Node.js.

Never commit real database credentials, JWT secrets, or other private environment values.