# 📊 Code Analyzer

**Code Analyzer** es una extensión de Visual Studio Code diseñada para evaluaciones prácticas de programación. Mientras está activa, registra la evolución de la escritura de código durante la sesión y, al finalizar, genera un reporte de evaluación en formato PDF.

---

## ✅ Requisitos Previos

* **Visual Studio Code** `1.74.0` o superior.
* Una carpeta de proyecto abierta mediante **Archivo > Abrir carpeta** (el monitoreo requiere un *workspace* activo para iniciar).

---

## 🚀 Modo de Uso

1. Abrir la carpeta del proyecto en Visual Studio Code.
2. Presionar `Alt + F5` (en macOS: `Cmd + F5`) o ejecutar **`Code Analyzer: Iniciar Monitoreo`** desde la Paleta de Comandos (`Ctrl + Shift + P`).
3. Ingresar el nombre completo en la ventana de registro y seleccionar **Comenzar evaluación**.
4. Desarrollar el código con normalidad. El estado del monitoreo y la calificación actual permanecerán visibles en la barra de estado (esquina inferior derecha).
5. Al concluir, presionar `Shift + Alt + F5` (en macOS: `Shift + Cmd + F5`) o ejecutar **`Code Analyzer: Detener Monitoreo`**. El reporte PDF se generará automáticamente en la raíz de la carpeta de trabajo.

---

## ✍️ Comportamiento Durante el Monitoreo

**Code Analyzer** realiza un seguimiento del desarrollo durante la sesión de evaluación, registrando los cambios realizados en los archivos del proyecto.

Durante el proceso:
* Se analiza la evolución de la escritura de código.
* Se registran eventos relevantes para la evaluación.
* Se identifican patrones de edición que requieren revisión.
* Se actualiza la calificación conforme a los parámetros establecidos.

---

## ⌨️ Comandos Disponibles

| Comando | Descripción | Windows / Linux | macOS |
| :--- | :--- | :---: | :---: |
| **Iniciar Monitoreo** | Inicia la sesión y solicita el registro de nombre | `Alt + F5` | `Cmd + F5` |
| **Detener Monitoreo** | Finaliza la sesión y genera el reporte PDF | `Shift + Alt + F5` | `Shift + Cmd + F5` |
| **Mostrar Puntuación** | Muestra la calificación y advertencias actuales | `Ctrl + Shift + S` | `Cmd + Shift + S` |
| **Verificar Estado** | Muestra el resumen general de la sesión activa | `Ctrl + Shift + V` | `Cmd + Shift + V` |
| **Generar Reporte PDF** | Exporta manualmente el documento de evaluación | *Paleta de comandos* | *Paleta de comandos* |

> Todos los comandos están accesibles desde la Paleta de Comandos buscando **`Code Analyzer`**.