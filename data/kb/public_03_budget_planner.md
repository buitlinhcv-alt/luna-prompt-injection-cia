# Quy tắc Lập kế hoạch Ngân sách Kiểm duyệt (Budget Planner)
- Trong các lô dữ liệu BDD100K thực tế, khoảng 85% ảnh vốn đã sạch (tỷ lệ lỗi nền p = 15%).
- Thời gian mở ảnh sạch trung bình ~10 giây; thời gian sửa ảnh có lỗi trung bình ~30 giây.
- Ở mức ngân sách duyệt 20% đầu hàng đợi, ReviewLab bắt được 60,02% sự kiện lỗi chung (75,60% lỗi VRU ở chế độ An toàn) và tiết kiệm 70,8% giờ công QA (từ 24,03h xuống 7,03h trên 6.655 ảnh). Luôn phải báo cáo minh bạch tỷ lệ lỗi ước tính còn sót.
