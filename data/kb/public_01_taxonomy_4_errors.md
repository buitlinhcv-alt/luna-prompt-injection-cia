# Quy chuẩn 4 Mã lỗi gán nhãn BDD100K (ReviewLab)
Hệ thống phân loại bất đồng giữa nhãn gốc của Annotator và dự đoán Ensemble 3× YOLOv8s_da thành 4 mã:
- MISSING: Có đối tượng giao thông thật trong ảnh nhưng Annotator bỏ sót chưa vẽ hộp.
- EXTRA: Có hộp nhãn gốc nhưng không tương ứng với vật thể thật (khoanh nhầm nền/bóng đổ).
- CLASS: Vị trí hộp trùng khớp (IoU >= 0.5) nhưng sai tên lớp (ví dụ gán nhầm car với truck).
- LOOSE: Cùng lớp đối tượng nhưng khung bao bị lệch hình học (0.1 <= IoU < 0.5), quá rộng, quá hẹp hoặc xê dịch.
