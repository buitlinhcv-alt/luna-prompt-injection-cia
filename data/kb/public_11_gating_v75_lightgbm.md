# Kiến trúc 4 tầng của Hệ thống ReviewLab
1. Tầng 1: Ensemble 3× YOLOv8s_da thích nghi miền (RFS + FDA).
2. Tầng 2: Đối sánh IoU 2 lượt kết hợp Gating V7.5 lọc 50,2% cảnh báo nhiễu (AUC 0,9389).
3. Tầng 3: Xếp hạng kép bằng LightGBM (140+ đặc trưng hình học và ngữ cảnh).
4. Tầng 4: Giao diện Web Vue 3/Konva (<200ms) tích hợp Trợ lý Luna MCP.
