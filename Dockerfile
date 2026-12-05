FROM node:22-alpine

WORKDIR /app

COPY package.json ./
COPY src ./src
COPY server ./server
COPY web ./web
COPY examples ./examples

ENV HOST=0.0.0.0
ENV PORT=8080

USER node

EXPOSE 8080

CMD ["node", "server/serve.js"]
