import threading
from scapy.all import sniff, wrpcap
import tkinter as tk
from tkinter import scrolledtext

packets = []        # List to hold captured packets
sniffing = False    # Flag to control sniffing thread

# Process each captured packet
def process_packet(packet):
    global packets
    packets.append(packet)
    text_area.insert(tk.END, packet.summary() + "\n")
    text_area.yview(tk.END)

# Start sniffing packets
def start_sniffing():
    global sniffing
    sniffing = True
    text_area.insert(tk.END, "Sniffing started...\n")
    sniff_thread = threading.Thread(target=lambda: sniff(
        filter="tcp port 80", prn=process_packet, stop_filter=lambda x: not sniffing))
    sniff_thread.daemon = True
    sniff_thread.start()

# Stop sniffing packets
def stop_sniffing():
    global sniffing
    sniffing = False
    text_area.insert(tk.END, "Sniffing stopped.\n")

# Save packets to file
def save_packets():
    if packets:
        wrpcap("captured_gui_packets.pcap", packets)
        text_area.insert(tk.END, "Packets saved to captured_gui_packets.pcap\n")
    else:
        text_area.insert(tk.END, "No packets to save.\n")

# --- GUI Setup ---
root = tk.Tk()
root.title("Simple GUI Packet Sniffer")
root.geometry("600x400")

# Text box to display packets
text_area = scrolledtext.ScrolledText(root, wrap=tk.WORD, width=70, height=20)
text_area.pack(pady=10)

# Control buttons
button_frame = tk.Frame(root)
button_frame.pack()

start_btn = tk.Button(button_frame, text="Start Sniffing", command=start_sniffing)
start_btn.grid(row=0, column=0, padx=10)

stop_btn = tk.Button(button_frame, text="Stop Sniffing", command=stop_sniffing)
stop_btn.grid(row=0, column=1, padx=10)

save_btn = tk.Button(button_frame, text="Save Packets", command=save_packets)
save_btn.grid(row=0, column=2, padx=10)

root.mainloop()
