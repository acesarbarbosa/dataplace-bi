##Imagem oficial leve do Node.js 20 LTS (Alpine Linux)

FROM node:20-alpine

##Cria diretório da aplicação

WORKDIR /usr/src/app

##Copia os arquivos de dependências

COPY package*.json ./

##Instala dependências de produção

RUN npm install --omit=dev

##Copia todo o projeto e garante o frontend em ./public/index.html

COPY . .
RUN mkdir -p /usr/src/app/public && if [ -f /usr/src/app/index.html ]; then cp /usr/src/app/index.html /usr/src/app/public/index.html; fi

##Valida sintaxe do server.js antes de publicar a imagem

RUN node --check server.js

##Garante pastas de persistência com permissão para o usuário node

RUN mkdir -p /usr/src/app/storage /usr/src/app/data && chown -R node:node /usr/src/app

##Define usuário sem privilégios de root para maior segurança

USER node

##Porta interna exposta pelo container

EXPOSE 5050

##Verificação automática de saúde do container (rota real /api/health)

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:5050/api/health || exit 1

##Comando de inicialização

CMD ["node", "server.js"]
