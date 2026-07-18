FROM nginx:1.25-alpine

# Static bank UI
COPY src/ /usr/share/nginx/html/

# Reverse-proxy config (serves UI, proxies /api -> api service)
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
