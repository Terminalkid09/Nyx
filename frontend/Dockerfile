FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
RUN npm run build

FROM nginx:alpine
RUN apk add --no-cache jq
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY docker-entrypoint.d/10-nyx-api-key.envsh /docker-entrypoint.d/10-nyx-api-key.envsh
RUN chmod +x /docker-entrypoint.d/10-nyx-api-key.envsh
EXPOSE 80
