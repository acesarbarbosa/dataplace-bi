# Imagem oficial leve do Node.js 20 LTS (Alpine Linux)
FROM node:20-alpine

# Cria diretório da aplicação
WORKDIR /usr/src/app

# Copia os arquivos de dependências
COPY package*.json ./

# Instala dependências de produção
RUN npm install --omit=dev

# Copia o código da API e o frontend estático
COPY server.js ./
COPY index.html ./public/index.html

# Garante pasta de persistência com permissão para o usuário node
RUN mkdir -p /usr/src/app/storage && chown -R node:node /usr/src/app

# Define usuário sem privilégios de root para maior segurança
USER node

# Porta interna exposta pelo container
EXPOSE 5050

# Verificação automática de saúde do container (Healthcheck)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:5050/health || exit 1

# Comando de inicialização
CMD ["node", "server.js"]
