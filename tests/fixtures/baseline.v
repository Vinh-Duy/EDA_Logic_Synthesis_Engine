module reference(input p0, p1, p2, p3, output q0, q1, q2, q3, q4, q5, q6);
  assign q0 = p0 & ~p1;
  assign q1 = p1;
  assign q2 = (p0 & ~p1) | p2;
  assign q3 = 1'b1;
  assign q4 = q0;
  assign q5 = 1'b0;
  assign q6 = p0 & ~p1;
endmodule
