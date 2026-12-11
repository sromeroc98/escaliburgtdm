# Excalibur

## Inicio local

Requiere Node.js 20 o superior. Desde esta carpeta ejecuta:

```sh
node server.mjs
```

Abre `http://localhost:3000`. No requiere instalar paquetes.

## Publicación

Publícala como servicio web de Node, no como sitio estático. Comando de inicio:
`node server.mjs`. Define `NODE_ENV=production` para activar cookies `Secure` y HSTS; el proveedor debe ofrecer HTTPS. El servidor solo publica `index.html`; no sirve `users.json`.

## Acceso y datos

Las contraseñas se verifican en el servidor mediante scrypt. El navegador recibe una cookie de sesión HttpOnly, SameSite Strict, con vencimiento de ocho horas. El inicio limita intentos fallidos por IP. El archivo `users.json` contiene únicamente sales criptográficas y hashes, nunca contraseñas en texto.

Esta versión es una demostración: pedidos, movimientos e inventario se guardan en el almacenamiento local de cada navegador. No se comparten ni respaldan entre usuarios. Para usarla con información real del negocio hace falta trasladar esos datos a una base de datos y proteger cada operación con permisos en el servidor.
