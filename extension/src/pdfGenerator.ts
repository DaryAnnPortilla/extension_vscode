import PDFDocument from 'pdfkit';
import * as fs from 'fs';

export interface PdfReportData {
    studentName: string;
    sessionCode: string;
    duration: string;
    totalFiles: number;
    safeOperations: number;
    totalPenalties: number;
    totalWarnings: number;
    finalScore: number;
    maxScore: number;
    penaltyAmount: number;
    effectiveness: string;
    fileDetails: Array<{
        fileName: string;
        safeOps: number;
        changesAnalyzed: number;
        suspiciousCount: number;
    }>;
    suspiciousSnippets: Array<{
        fileName: string;
        timestamp: string;
        reason: string;
        code: string;
    }>;
}

const PAGE_MARGIN = 51;      // ~18mm en puntos A4
const CONTENT_WIDTH = 493;   // 595 - 102
const PAGE_BOTTOM = 755;     // Límite inferior antes del footer

// Paleta azul institucional + gris editorial para el reporte
const COLORS = {
    ink: '#283444',          // Texto principal y títulos
    inkSoft: '#475569',      // Texto secundario
    muted: '#7b8491',        // Etiquetas y textos informativos
    skyPrimary: '#3569b7',   // Azul institucional (CODE ANALYZER y títulos)
    skyDark: '#315b91',      // Azul oscuro para encabezados
    skyTint: '#f5f7fa',      // Fondo gris azulado muy suave
    skySoftBg: '#eef3fc',    // Fondo del panel de calificación
    ruleStrong: '#aebaca',   // Bordes principales
    ruleMid: '#cbd3dd',      // Bordes intermedios
    ruleLight: '#e1e5eb',    // Líneas divisorias suaves
    bgCode: '#ffffff',       // Fondo del código
    accent: '#b83232',       // Rojo para alertas y cambios sospechosos
    accentBg: '#fdf2f2',     // Fondo de alertas
    success: '#3b8060',      // Verde para operaciones seguras
    successBg: '#f0f6f2'     // Fondo de indicadores positivos
};

export class PdfReportGenerator {
    public static generatePdf(outputPath: string, data: PdfReportData): Promise<void> {
        return new Promise((resolve, reject) => {
            // bufferPages: true permite numerar "Página X de Y" al final
            const doc = new PDFDocument({
                margin: PAGE_MARGIN,
                size: 'A4',
                bufferPages: true
            });
            const stream = fs.createWriteStream(outputPath);
            doc.pipe(stream);

            this.renderLetterhead(doc, data);
            this.renderTitleBlock(doc);
            this.renderExecGrid(doc, data);
            this.renderFileDetails(doc, data);
            this.renderSuspiciousSnippets(doc, data);
            this.renderPageFooters(doc);

            doc.end();

            stream.on('finish', () => resolve());
            stream.on('error', (err) => reject(err));
        });
    }

    private static checkPageBreak(doc: PDFKit.PDFDocument, neededHeight: number) {
        if (doc.y + neededHeight > PAGE_BOTTOM) {
            doc.addPage();
        }
    }

    // 1. Membrete superior (.letterhead)
    private static renderLetterhead(doc: PDFKit.PDFDocument, data: PdfReportData) {
        const y = doc.y;

        doc.font('Helvetica-Bold')
            .fontSize(8)
            .fillColor(COLORS.skyPrimary)
            .text('CODE ANALYZER', PAGE_MARGIN, y);

        doc.font('Helvetica')
           .fontSize(8)
           .fillColor(COLORS.muted)
           .text('CÓDIGO: ', PAGE_MARGIN, y, {
               width: CONTENT_WIDTH - 76,
               align: 'right'
           });

        doc.font('Courier-Bold')
           .fontSize(8.5)
           .fillColor(COLORS.ink)
           .text(data.sessionCode, PAGE_MARGIN, y, {
               width: CONTENT_WIDTH,
               align: 'right'
           });

        const lineY = y + 14;
        doc.moveTo(PAGE_MARGIN, lineY)
           .lineTo(PAGE_MARGIN + CONTENT_WIDTH, lineY)
           .lineWidth(1.5)
           .strokeColor(COLORS.skyPrimary)
           .stroke();

        doc.y = lineY + 14;
        doc.x = PAGE_MARGIN;
    }

    // 2. Bloque de Título y Fecha (.title-block)
    private static renderTitleBlock(doc: PDFKit.PDFDocument) {
        const titleY = doc.y;

        doc.font('Helvetica-Bold')
           .fontSize(16.5)
           .fillColor(COLORS.ink)
           .text('Reporte de Evaluación de Código', PAGE_MARGIN, titleY);

        const now = new Date();
        const dateStr = now.toLocaleDateString('es-EC', {
            day: 'numeric',
            month: 'long',
            year: 'numeric'
        });
        const timeStr = now.toLocaleTimeString('es-EC', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });

        doc.font('Helvetica-Oblique')
           .fontSize(8.5)
           .fillColor(COLORS.muted)
           .text(`Emitido el ${dateStr}\nHora de cierre: ${timeStr}`, PAGE_MARGIN, titleY - 1, {
               width: CONTENT_WIDTH,
               align: 'right'
           });

        const bottomLineY = titleY + 26;
        doc.moveTo(PAGE_MARGIN, bottomLineY)
           .lineTo(PAGE_MARGIN + CONTENT_WIDTH, bottomLineY)
           .lineWidth(0.5)
           .strokeColor(COLORS.ruleLight)
           .stroke();

        doc.y = bottomLineY + 14;
        doc.x = PAGE_MARGIN;
    }

    // 3. Resumen Ejecutivo en 2 Columnas (.exec-grid)
    private static renderExecGrid(doc: PDFKit.PDFDocument, data: PdfReportData) {
        const boxTop = doc.y;
        const leftWidth = Math.round(CONTENT_WIDTH * 0.57); // Proporción ~1.35fr
        const rightWidth = CONTENT_WIDTH - leftWidth;      // Proporción ~1fr
        const rowHeight = 25;
        const totalHeight = rowHeight * 4; // 100pt

        // --- Columna Izquierda: Tabla de metadatos (.meta-table) ---
        const keyColWidth = Math.round(leftWidth * 0.39);
        const valColWidth = leftWidth - keyColWidth;

        const metaRows = [
            { k: 'ESTUDIANTE', v: data.studentName, bold: true, mono: false },
            { k: 'ID DE SESIÓN', v: data.sessionCode, bold: false, mono: true },
            { k: 'DURACIÓN ACTIVA', v: data.duration, bold: false, mono: false },
            { k: 'ARCHIVOS EVALUADOS', v: `${data.totalFiles} archivos en espacio de trabajo`, bold: false, mono: false }
        ];

        metaRows.forEach((row, idx) => {
            const rY = boxTop + idx * rowHeight;

            // Celda clave con fondo celeste suave
            doc.rect(PAGE_MARGIN, rY, keyColWidth, rowHeight)
               .fill(COLORS.skyTint);

            // Celda valor blanca
            doc.rect(PAGE_MARGIN + keyColWidth, rY, valColWidth, rowHeight)
               .fill('#ffffff');

            // Línea divisoria vertical entre clave y valor
            doc.moveTo(PAGE_MARGIN + keyColWidth, rY)
               .lineTo(PAGE_MARGIN + keyColWidth, rY + rowHeight)
               .lineWidth(0.5)
               .strokeColor(COLORS.ruleLight)
               .stroke();

            // Línea horizontal inferior entre filas
            if (idx < metaRows.length - 1) {
                doc.moveTo(PAGE_MARGIN, rY + rowHeight)
                   .lineTo(PAGE_MARGIN + leftWidth, rY + rowHeight)
                   .lineWidth(0.5)
                   .strokeColor(COLORS.ruleLight)
                   .stroke();
            }

            doc.font('Helvetica-Bold')
               .fontSize(7)
               .fillColor(COLORS.skyDark)
               .text(row.k, PAGE_MARGIN + 8, rY + 9, { width: keyColWidth - 14 });

            const valFont = row.mono ? 'Courier' : (row.bold ? 'Helvetica-Bold' : 'Helvetica');
            doc.font(valFont)
               .fontSize(row.mono ? 8.5 : 9)
               .fillColor(COLORS.ink)
               .text(row.v, PAGE_MARGIN + keyColWidth + 8, rY + 8, { width: valColWidth - 14 });
        });

        // --- Columna Derecha: Panel de Calificación (.score-panel) ---
        const rightX = PAGE_MARGIN + leftWidth;
        const scoreTopHeight = 46;

        // Fondo celeste pastel para calificación final
        doc.rect(rightX, boxTop, rightWidth, scoreTopHeight)
           .fill(COLORS.skySoftBg);

        doc.font('Helvetica-Bold')
           .fontSize(7)
           .fillColor(COLORS.skyDark)
           .text('CALIFICACIÓN FINAL', rightX, boxTop + 7, {
               width: rightWidth,
               align: 'center'
           });

        const scoreStr = data.finalScore.toFixed(2);
        doc.font('Courier-Bold')
           .fontSize(20)
           .fillColor(COLORS.ink)
           .text(scoreStr, rightX, boxTop + 19, {
               width: rightWidth - 34,
               align: 'center'
           });

        doc.font('Helvetica')
           .fontSize(10)
           .fillColor(COLORS.muted)
           .text(`/ ${data.maxScore}`, rightX + (rightWidth / 2) + 20, boxTop + 26);

        // Línea divisoria bajo score-top
        doc.moveTo(rightX, boxTop + scoreTopHeight)
           .lineTo(rightX + rightWidth, boxTop + scoreTopHeight)
           .lineWidth(0.5)
           .strokeColor(COLORS.ruleLight)
           .stroke();

        // Lista KPI inferior (.kpi-list)
        const kpiHeight = (totalHeight - scoreTopHeight) / 3; // 18pt cada fila
        const totalDeducted = (data.totalPenalties * data.penaltyAmount).toFixed(2);

        const kpis = [
            { label: 'Penalizaciones', val: `${data.totalPenalties} (-${totalDeducted} pts)`, isNeg: data.totalPenalties > 0 },
            { label: 'Advertencias', val: `${data.totalWarnings}`, isNeg: false },
            { label: 'Tasa de escritura limpia', val: `${data.effectiveness} %`, isNeg: false }
        ];

        kpis.forEach((item, idx) => {
            const kY = boxTop + scoreTopHeight + idx * kpiHeight;

            if (idx > 0) {
                doc.moveTo(rightX, kY)
                   .lineTo(rightX + rightWidth, kY)
                   .lineWidth(0.5)
                   .strokeColor(COLORS.ruleLight)
                   .stroke();
            }

            doc.font('Helvetica')
               .fontSize(8.5)
               .fillColor(COLORS.inkSoft)
               .text(item.label, rightX + 9, kY + 4.5, { width: rightWidth - 85 });

            doc.font('Courier-Bold')
               .fontSize(8.5)
               .fillColor(item.isNeg ? COLORS.accent : COLORS.ink)
               .text(item.val, rightX + 9, kY + 4.5, {
                   width: rightWidth - 18,
                   align: 'right'
               });
        });

        // Divisor central y borde exterior completo del grid
        doc.moveTo(rightX, boxTop)
           .lineTo(rightX, boxTop + totalHeight)
           .lineWidth(0.75)
           .strokeColor(COLORS.skyPrimary)
           .stroke();

        doc.rect(PAGE_MARGIN, boxTop, CONTENT_WIDTH, totalHeight)
           .lineWidth(0.75)
           .strokeColor(COLORS.skyPrimary)
           .stroke();

        // Nota metodológica (.footnote-rule)
        doc.font('Helvetica-Oblique')
           .fontSize(8)
           .fillColor(COLORS.muted)
           .text(
               `* Nota metodológica: La evaluación parte de ${data.maxScore.toFixed(2)} puntos; cada penalización confirmada descuenta ${data.penaltyAmount} puntos.`,
               PAGE_MARGIN,
               boxTop + totalHeight + 6
           );

        doc.y = boxTop + totalHeight + 24;
        doc.x = PAGE_MARGIN;
    }

    // Encabezado de sección numerado (01, 02)
    private static renderSectionHeading(doc: PDFKit.PDFDocument, num: string, title: string) {
        this.checkPageBreak(doc, 38);

        const y = doc.y;

        doc.font('Helvetica-Bold')
           .fontSize(9.5)
           .fillColor(COLORS.skyPrimary)
           .text(num, PAGE_MARGIN, y + 1.5, { continued: true });

        doc.font('Helvetica-Bold')
           .fontSize(11.5)
           .fillColor(COLORS.ink)
           .text(`  ${title}`);

        const lineY = doc.y + 4;
        doc.moveTo(PAGE_MARGIN, lineY)
           .lineTo(PAGE_MARGIN + CONTENT_WIDTH, lineY)
           .lineWidth(1)
           .strokeColor(COLORS.skyPrimary)
           .stroke();

        doc.y = lineY + 10;
        doc.x = PAGE_MARGIN;
    }

    // 4. Tabla Académica estilo Booktabs (table.booktabs)
    private static renderFileDetails(doc: PDFKit.PDFDocument, data: PdfReportData) {
        this.renderSectionHeading(doc, '01', 'Actividad registrada por archivo');

        const headerHeight = 26;
        const rowHeight = 22;

        this.checkPageBreak(doc, headerHeight + rowHeight);

        const tableTop = doc.y;

        // Fondo celeste muy suave en encabezado de tabla
        doc.rect(PAGE_MARGIN, tableTop, CONTENT_WIDTH, headerHeight)
           .fill(COLORS.skyTint);

        // Regla superior gruesa Booktabs
        doc.moveTo(PAGE_MARGIN, tableTop)
           .lineTo(PAGE_MARGIN + CONTENT_WIDTH, tableTop)
           .lineWidth(1.2)
           .strokeColor(COLORS.skyPrimary)
           .stroke();

        doc.font('Helvetica-Bold').fontSize(7.5).fillColor(COLORS.skyDark);
        doc.text('ARCHIVO', PAGE_MARGIN + 6, tableTop + 9, { width: 215 });
        doc.text('OPS. SEGURAS', PAGE_MARGIN + 225, tableTop + 9, { width: 82, align: 'right' });
        doc.text('CAMBIOS\nANALIZADOS', PAGE_MARGIN + 315, tableTop + 4, { width: 82, align: 'right' });
        doc.text('FRAGMENTOS\nSOSPECHOSOS', PAGE_MARGIN + 405, tableTop + 4, { width: 82, align: 'right' });

        // Regla inferior del encabezado
        doc.moveTo(PAGE_MARGIN, tableTop + headerHeight)
           .lineTo(PAGE_MARGIN + CONTENT_WIDTH, tableTop + headerHeight)
           .lineWidth(0.75)
           .strokeColor(COLORS.skyPrimary)
           .stroke();

        let currentY = tableTop + headerHeight;

        data.fileDetails.forEach((file, idx) => {
            if (currentY + rowHeight > PAGE_BOTTOM) {
                doc.addPage();
                currentY = PAGE_MARGIN;
            }

            const isLast = idx === data.fileDetails.length - 1;
            const hasAlert = file.suspiciousCount > 0;

            // Resaltar fila en rosado muy suave si tiene fragmentos sospechosos (.has-alert)
            if (hasAlert) {
                doc.rect(PAGE_MARGIN, currentY, CONTENT_WIDTH, rowHeight)
                   .fill(COLORS.accentBg);
            }

            doc.font(hasAlert ? 'Courier-Bold' : 'Courier')
               .fontSize(9)
               .fillColor(COLORS.ink)
               .text(file.fileName, PAGE_MARGIN + 6, currentY + 6.5, { width: 215 });

            doc.font('Courier')
               .fontSize(9)
               .fillColor(COLORS.ink)
               .text(String(file.safeOps), PAGE_MARGIN + 225, currentY + 6.5, { width: 82, align: 'right' })
               .text(String(file.changesAnalyzed), PAGE_MARGIN + 315, currentY + 6.5, { width: 82, align: 'right' });

            doc.font(hasAlert ? 'Courier-Bold' : 'Courier')
               .fillColor(hasAlert ? COLORS.accent : COLORS.ink)
               .text(String(file.suspiciousCount), PAGE_MARGIN + 405, currentY + 6.5, { width: 82, align: 'right' });

            currentY += rowHeight;

            // Línea inferior (gruesa al final de tabla, fina entre filas)
            doc.moveTo(PAGE_MARGIN, currentY)
               .lineTo(PAGE_MARGIN + CONTENT_WIDTH, currentY)
               .lineWidth(isLast ? 1.2 : 0.5)
               .strokeColor(isLast ? COLORS.skyPrimary : COLORS.ruleLight)
               .stroke();
        });

        doc.y = currentY + 22;
        doc.x = PAGE_MARGIN;
    }

    // 5. Fichas de Evidencia (.evidence-item)
    private static renderSuspiciousSnippets(doc: PDFKit.PDFDocument, data: PdfReportData) {
        this.renderSectionHeading(doc, '02', 'Evidencia de código copiado o cambios abruptos');

        if (data.suspiciousSnippets.length === 0) {
            doc.rect(PAGE_MARGIN, doc.y, CONTENT_WIDTH, 30)
               .fillAndStroke(COLORS.successBg, '#bbf7d0');

            doc.font('Helvetica-Bold')
               .fontSize(9)
               .fillColor(COLORS.success)
               .text(
                   'No se detectaron fragmentos sospechosos durante la sesión. ¡Excelente trabajo!',
                   PAGE_MARGIN + 10,
                   doc.y + 10
               );
            return;
        }

        data.suspiciousSnippets.forEach((item, index) => {
            const cleanCode = item.code.replace(/\r/g, '');
            const truncated = cleanCode.length > 380 ? cleanCode.substring(0, 380) + '\n...' : cleanCode;
            const lines = truncated.split('\n');

            const headHeight = 22;
            const metaHeight = 20;
            const lineHeight = 12.5;
            const codePad = 7;
            const codeHeight = lines.length * lineHeight + codePad * 2;
            const totalBoxHeight = headHeight + metaHeight + codeHeight;

            this.checkPageBreak(doc, totalBoxHeight + 14);

            const boxTop = doc.y;

            // Fondo general y borde medio de la ficha
            doc.rect(PAGE_MARGIN, boxTop, CONTENT_WIDTH, totalBoxHeight)
               .fillAndStroke('#fcfcfc', COLORS.ruleMid);

            // Cabecera de ficha (.evidence-head) con tinte celeste
            doc.rect(PAGE_MARGIN + 0.5, boxTop + 0.5, CONTENT_WIDTH - 1, headHeight - 0.5)
               .fill(COLORS.skyTint);

            doc.font('Helvetica-Bold')
               .fontSize(9)
               .fillColor(COLORS.ink)
               .text(`Fragmento #${index + 1} — `, PAGE_MARGIN + 11, boxTop + 6.5, { continued: true })
               .font('Courier-Bold')
               .text(item.fileName);

            doc.font('Helvetica-Bold')
               .fontSize(7.5)
               .fillColor(COLORS.accent)
               .text('PEGADO EXTERNO DETECTADO', PAGE_MARGIN + 10, boxTop + 7.5, {
                   width: CONTENT_WIDTH - 20,
                   align: 'right'
               });

            // Línea divisoria bajo cabecera
            const metaTop = boxTop + headHeight;
            doc.moveTo(PAGE_MARGIN, metaTop)
               .lineTo(PAGE_MARGIN + CONTENT_WIDTH, metaTop)
               .lineWidth(0.5)
               .strokeColor(COLORS.ruleLight)
               .stroke();

            // Fila de metadatos (.evidence-meta)
            doc.rect(PAGE_MARGIN + 0.5, metaTop + 0.5, CONTENT_WIDTH - 1, metaHeight - 0.5)
               .fill('#ffffff');

            doc.font('Helvetica-Bold')
               .fontSize(7.5)
               .fillColor(COLORS.muted)
               .text('MOTIVO: ', PAGE_MARGIN + 11, metaTop + 6.5, { continued: true })
               .font('Helvetica')
               .fontSize(8.5)
               .fillColor(COLORS.inkSoft)
               .text(`${item.reason}     `, { continued: true })
               .font('Helvetica-Bold')
               .fontSize(7.5)
               .fillColor(COLORS.muted)
               .text('HORA: ', { continued: true })
               .font('Courier')
               .fontSize(8.5)
               .fillColor(COLORS.inkSoft)
               .text(item.timestamp);

            // Bloque de código numerado (pre.code)
            const codeTop = metaTop + metaHeight;
            const gutterWidth = 26;

            doc.moveTo(PAGE_MARGIN, codeTop)
               .lineTo(PAGE_MARGIN + CONTENT_WIDTH, codeTop)
               .lineWidth(0.5)
               .strokeColor(COLORS.ruleLight)
               .stroke();

            // Separador vertical de números de línea
            doc.moveTo(PAGE_MARGIN + gutterWidth + 3, codeTop)
               .lineTo(PAGE_MARGIN + gutterWidth + 3, boxTop + totalBoxHeight)
               .lineWidth(0.5)
               .strokeColor(COLORS.ruleLight)
               .stroke();

            lines.forEach((lineText, lineIdx) => {
                const textY = codeTop + codePad + lineIdx * lineHeight;

                doc.font('Courier')
                   .fontSize(8)
                   .fillColor('#94a3b8')
                   .text(String(lineIdx + 1), PAGE_MARGIN + 5, textY, {
                       width: gutterWidth - 6,
                       align: 'right'
                   });

                doc.font('Courier')
                   .fontSize(8.5)
                   .fillColor(COLORS.ink)
                   .text(lineText, PAGE_MARGIN + gutterWidth + 11, textY, {
                       width: CONTENT_WIDTH - gutterWidth - 19,
                       lineBreak: false
                   });
            });

            // Borde izquierdo grueso (3pt) de acento sobre toda la ficha
            doc.rect(PAGE_MARGIN, boxTop, 3, totalBoxHeight)
               .fill(COLORS.accent);

            doc.y = boxTop + totalBoxHeight + 14;
            doc.x = PAGE_MARGIN;
        });
    }

    // 6. Pie de Página en todas las hojas (.footer)
    private static renderPageFooters(doc: PDFKit.PDFDocument) {
        const range = doc.bufferedPageRange();
        const totalPages = range.count;

        for (let i = 0; i < totalPages; i++) {
            doc.switchToPage(i);
            const footerY = 782;

            doc.moveTo(PAGE_MARGIN, footerY - 6)
               .lineTo(PAGE_MARGIN + CONTENT_WIDTH, footerY - 6)
               .lineWidth(0.75)
               .strokeColor(COLORS.skyPrimary)
               .stroke();

            doc.font('Helvetica')
               .fontSize(7.5)
               .fillColor(COLORS.muted)
               .text(
                   'Documento generado automáticamente por extensión de monitoreo VS Code.',
                   PAGE_MARGIN,
                   footerY,
                   { width: CONTENT_WIDTH - 80 }
               );

            doc.font('Helvetica-Bold')
               .fontSize(7.5)
               .fillColor(COLORS.skyDark)
               .text(
                   `Página ${i + 1} de ${totalPages}`,
                   PAGE_MARGIN,
                   footerY,
                   { width: CONTENT_WIDTH, align: 'right' }
               );
        }
    }
}