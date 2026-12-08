from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from datetime import datetime


def generate_security_report(
    filename,
    title,
    summary,
    findings=None
):

    document = SimpleDocTemplate(
        filename,
        pagesize=A4,
        rightMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm
    )

    styles = getSampleStyleSheet()

    elements = []

    # TITLE
    elements.append(
        Paragraph(title, styles["Title"])
    )

    elements.append(Spacer(1, 15))

    # DATE
    elements.append(
        Paragraph(
            "Generated: " + datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 20))

    # SUMMARY
    elements.append(
        Paragraph(
            "Analysis Summary",
            styles["Heading2"]
        )
    )

    table_data = [["Metric", "Value"]]

    for key, value in summary.items():

        table_data.append([
            str(key),
            str(value)
        ])

    table = Table(
        table_data,
        colWidths=[7 * cm, 10 * cm]
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    elements.append(table)

    elements.append(Spacer(1, 20))

    # FINDINGS
    elements.append(
        Paragraph(
            "Security Findings",
            styles["Heading2"]
        )
    )

    if findings:

        for finding in findings:

            elements.append(
                Paragraph(
                    str(finding),
                    styles["Normal"]
                )
            )

            elements.append(Spacer(1, 8))

    else:

        elements.append(
            Paragraph(
                "No findings were supplied.",
                styles["Normal"]
            )
        )

    elements.append(Spacer(1, 25))

    # DISCLAIMER
    elements.append(
        Paragraph(
            "Disclaimer: Findings are automated analytical "
            "results and require human validation.",
            styles["Italic"]
        )
    )

    # CREATE PDF
    document.build(elements)

    return filename
