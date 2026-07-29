import { useEffect, useRef, useState } from "react";
import { Html5Qrcode } from "html5-qrcode";
import { Camera, X } from "lucide-react";

export function CameraScanner({ onResult, onClose }: { onResult: (text: string) => void; onClose: () => void }) {
  const containerId = "qr-camera-region";
  const scannerRef = useRef<Html5Qrcode | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    const scanner = new Html5Qrcode(containerId, { verbose: false });
    scannerRef.current = scanner;

    scanner
      .start(
        { facingMode: "environment" },
        { fps: 10, qrbox: { width: 260, height: 260 }, aspectRatio: 1 },
        (decodedText) => {
          if (!mounted) return;
          onResult(decodedText);
        },
        () => {}
      )
      .catch((e) => setError(String(e?.message || e)));

    return () => {
      mounted = false;
      scanner.stop().then(() => scanner.clear()).catch(() => {});
    };
  }, [onResult]);

  return (
    <div className="fixed inset-0 z-50 bg-background/95 backdrop-blur-xl flex flex-col">
      <div className="flex items-center justify-between p-4 border-b border-border">
        <div className="flex items-center gap-2">
          <Camera className="h-5 w-5 text-[color:var(--primary)]" />
          <span className="font-mono text-sm tracking-widest">LIVE SCAN</span>
        </div>
        <button onClick={onClose} className="rounded-full p-2 hover:bg-secondary transition">
          <X className="h-5 w-5" />
        </button>
      </div>

      <div className="flex-1 flex items-center justify-center p-4">
        <div className="relative w-full max-w-md aspect-square rounded-3xl overflow-hidden glass ring-2 ring-[color:var(--primary)]/40">
          <div id={containerId} className="absolute inset-0" />
          <div className="pointer-events-none absolute inset-8 border-2 border-[color:var(--primary)] rounded-2xl">
            <div className="absolute -top-1 -left-1 h-6 w-6 border-t-4 border-l-4 border-[color:var(--primary)] rounded-tl-2xl" />
            <div className="absolute -top-1 -right-1 h-6 w-6 border-t-4 border-r-4 border-[color:var(--primary)] rounded-tr-2xl" />
            <div className="absolute -bottom-1 -left-1 h-6 w-6 border-b-4 border-l-4 border-[color:var(--primary)] rounded-bl-2xl" />
            <div className="absolute -bottom-1 -right-1 h-6 w-6 border-b-4 border-r-4 border-[color:var(--primary)] rounded-br-2xl" />
            <div className="absolute inset-x-0 top-0 h-1 bg-gradient-to-r from-transparent via-[color:var(--primary)] to-transparent animate-scan shadow-[0_0_20px_var(--primary)]" />
          </div>
        </div>
      </div>

      <div className="p-4 text-center text-sm text-muted-foreground font-mono">
        {error ? <span className="text-[color:var(--danger)]">{error}</span> : "Point your camera at a QR code"}
      </div>
    </div>
  );
}
