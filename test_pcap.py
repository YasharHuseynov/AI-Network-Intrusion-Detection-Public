from pcap_analyzer import analyze_pcap

result = analyze_pcap(
    "dataset/sample.pcap"
)

print("SUMMARY")

for key, value in result["summary"].items():
    print(key, ":", value)

print("\nPROTOCOLS")

print(result["protocols"])

print("\nTOP SOURCES")

print(result["top_sources"])

print("\nALERTS")

print(result["alerts"])