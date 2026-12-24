FROM node:24-alpine AS build
WORKDIR /app
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM nginx:1.27-alpine
COPY web/nginx.conf.template /etc/helio-scan/nginx.conf.template
COPY web/docker-entrypoint.d/40-helio-scan-config.sh /docker-entrypoint.d/40-helio-scan-config.sh
RUN chmod +x /docker-entrypoint.d/40-helio-scan-config.sh
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80 81
