FROM node:22-alpine AS build

WORKDIR /src/frontend

# package-lock.json references root package ("sbom": "file:..")
RUN printf '{"name":"sbom","private":true}\n' > /src/package.json

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html tsconfig.json vite.config.ts tailwind.config.js postcss.config.js ./
COPY public ./public
COPY src ./src

RUN npm run build

FROM nginx:alpine

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/frontend/dist /usr/share/nginx/html

EXPOSE 80

