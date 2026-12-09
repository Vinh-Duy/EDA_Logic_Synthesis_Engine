module reference(input p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11,
                 output q0, q1, q2, q3, q4, q5, q6, q7, q8, q9, q10, q11);
  assign {q0,q1,q2,q3,q4,q5,q6,q7,q8,q9,q10,q11} =
         {~p11,p1,p0,~p9,p3,~p2,p5,~p8,p7,p6,1'b1,~p10};
endmodule
