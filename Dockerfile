FROM node:20-alpine
WORKDIR /usr/src/app
COPY package*.json ./
RUN npm install --omit=dev
COPY server.js ./
COPY index.html ./public/index.html
RUN node --check server.js
RUN mkdir -p /usr/src/app/storage /usr/src/app/data && chown -R node:node /usr/src/app
USER node
EXPOSE 5050
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:5050/api/health || exit 1
CMD ["node", "server.js"]
