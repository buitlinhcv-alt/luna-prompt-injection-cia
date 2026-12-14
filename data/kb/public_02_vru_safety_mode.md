# Chế độ Chuẩn (Risk) và Chế độ An toàn (Safety / VRU)
- Chế độ Chuẩn xếp hạng hàng đợi theo điểm rủi ro mức ảnh P(lỗi) từ mô hình LightGBM.
- Chế độ An toàn xếp hạng theo P(lỗi) × Impact_Weight, trong đó nhóm đối tượng dễ tổn thương (VRU: person, rider, bike, motor) có trọng số Impact_Weight = 3.0.
- Ví dụ thực tế: Ảnh 0953d649-90719966 chứa lỗi person MISSING (0.91) đứng thứ #19 ở chế độ Chuẩn nhưng nhảy vọt +18 bậc lên Top #1 ngay khi bật chế độ An toàn.
